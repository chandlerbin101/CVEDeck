// 实战武库：严格沿用 CVEDeck 原版 Spotify 视觉语言（彩色渐变 Tile 网格 + 全页 Hero 详情 + 两栏 .cols）
// 融合 Devox 离线知识库（20 排查专题、23 实战技能、6246 H1 案例、28666 根因提炼）与原版基础手册（29 平台、58 工具、48 分类练手）。

import { html, raw, icon, invoke, $, $$, go, openUrl, copy, toast, store, fmtNum, fmtCompact, fmtDate, ago } from "../core.js";
import { gradient, sevBadge } from "../ui.js";
import { askAbout } from "../chat.js";

let DATA = null;
export async function learnData() {
  if (!DATA) DATA = await fetch("data/learn.json").then((r) => r.json()).catch(() => ({ platforms: [], tools: [], practice_by_category: {} }));
  return DATA;
}

let DEVOX_ZH = null;
export async function devoxZh() {
  if (!DEVOX_ZH) DEVOX_ZH = await fetch("data/devox_zh.json").then((r) => r.json()).catch(() => ({}));
  return DEVOX_ZH;
}

let OV_CACHE = null;
let H1_DEFAULT_CACHE = null;
let RAG_DEFAULT_CACHE = null;
const PACK_CACHE = new Map();
const SKILL_CACHE = new Map();

async function devoxOverview() {
  if (OV_CACHE) return OV_CACHE;
  const ov = await invoke("devox_overview").catch(() => null);
  if (ov?.available) OV_CACHE = ov;
  return ov;
}

const KIND_ZH = {
  "guided labs": "引导式实验平台",
  "practice range": "综合攻防靶场",
  "ctf platform": "CTF 竞技平台",
  "wargame": "闯关式演练场",
  "vulnerable app": "本地漏洞靶机",
  "knowledge base": "安全知识库",
  "research & advisories": "研究与漏洞公告",
};
const LEVEL_ZH = {
  "beginner": "入门",
  "beginner-intermediate": "入门至进阶",
  "intermediate-advanced": "进阶至高阶",
  "all levels": "全阶段适用",
};
const TOOL_CAT_ZH = {
  "recon": "信息收集",
  "web": "Web 攻防",
  "exploitation": "漏洞利用",
  "post-exploitation": "后渗透",
  "active-directory": "Active Directory 域渗透",
  "binary": "二进制利用 (Pwn)",
  "reversing": "逆向工程",
  "crypto": "密码分析",
  "forensics": "电子取证",
  "network": "网络协议与抓包",
  "password": "口令破解",
  "cloud": "云安全",
  "mobile": "移动安全",
  "wireless": "无线与射频",
  "devsecops": "DevSecOps 与供应链",
};
const kindZh = (k) => KIND_ZH[k] || k;
const levelZh = (l) => LEVEL_ZH[l] || l;
const toolCatZh = (c) => TOOL_CAT_ZH[c] || String(c || "").replace(/-/g, " ");

export const hueFor = (s) => { let h = 7; for (const c of String(s || "")) h = (h * 31 + c.charCodeAt(0)) % 360; return h; };
const cmd = (c) => html`<div class="lcmd"><code>${c}</code><button class="ibtn" data-copy="${c}" title="复制命令">${icon("lucide:copy")}</button></div>`;
const catName = (slug) => store.cats?.find?.((c) => c.slug === slug)?.name || slug;

function normSev(s) {
  const u = String(s || "").trim().toUpperCase();
  if (["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"].includes(u)) return u;
  return "";
}

function riskLabel(zh, r) { return zh?.risk_zh?.[r] || r || ""; }
function capLabel(zh, c) { return zh?.cap_zh?.[c] || c || ""; }
function classLabel(zh, c) { return zh?.class_zh?.[c] || c || ""; }
function originLabel(zh, o) { return zh?.origin_zh?.[o] || o || ""; }
function statusLabel(zh, s) { return zh?.status_zh?.[s] || s || ""; }

export function localizedPack(p, zh) {
  const zp = zh?.packs?.[p.id] || {};
  const classes = Array.isArray(p.vulnerabilityClasses) ? p.vulnerabilityClasses : [];
  return {
    id: p.id,
    group: zp.group || "authz",
    hue: zp.hue ?? hueFor(p.id),
    icon: zp.icon || "lucide:layers",
    title: zp.title || p.title || p.name || p.id,
    origTitle: p.title || p.name || p.id,
    summary: zp.summary || p.summary || "离线标准化漏洞排查路由、安全验证步骤与正反例边界对照清单。",
    risk: p.risk || "",
    riskZh: riskLabel(zh, p.risk),
    classes,
    classesZh: [...new Set(classes.map((c) => classLabel(zh, c)))],
    caps: Array.isArray(p.requiredCapabilities) ? p.requiredCapabilities : [],
    capsZh: (Array.isArray(p.requiredCapabilities) ? p.requiredCapabilities : []).map((c) => capLabel(zh, c)),
    safeChecks: zp.safeChecks || p.safeChecks || [],
    positiveControls: zp.positiveControls || p.positiveControls || [],
    negativeControls: zp.negativeControls || p.negativeControls || [],
    stopConditions: zp.stopConditions || p.stopConditions || [],
    checkerRequirements: zp.checkerRequirements || p.checkerRequirements || [],
    raw: p,
  };
}

function localizedSkill(s, zh) {
  const zs = zh?.skills?.[s.slug] || {};
  return {
    slug: s.slug || s.skill_id,
    skill_id: s.skill_id,
    group: zs.group || "access",
    hue: zs.hue ?? hueFor(s.slug || s.title),
    icon: zs.icon || "lucide:wrench",
    title: zs.title || s.title || s.slug,
    origTitle: s.title || s.slug,
    vulnClass: zs.vuln_class || s.vuln_class || "",
    origVulnClass: s.vuln_class || "",
    origin: s.origin || "",
    originZh: originLabel(zh, s.origin),
    statusZh: statusLabel(zh, s.status),
    applicability: zs.applicability || s.applicability || "",
    origApplicability: s.applicability || "",
    steps: zs.steps || s.steps || "",
    origSteps: s.steps || "",
    verification: zs.verification || s.verification || "",
    origVerification: s.verification || "",
    falsePositives: zs.false_positives || s.false_positives || "",
    origFalsePositives: s.false_positives || "",
    stopConditions: zs.stop_conditions || s.stop_conditions || "",
    origStopConditions: s.stop_conditions || "",
    raw: s,
  };
}

function renderMdSafe(text) {
  if (!text) return "";
  return window.DOMPurify ? window.DOMPurify.sanitize(window.marked.parse(String(text))) : String(text);
}

function wireMd(root) {
  for (const pre of $$(".md pre code", root)) window.hljs?.highlightElement(pre);
  for (const a of $$(".md a", root)) {
    const u = a.getAttribute("href");
    a.onclick = (ev) => { ev.preventDefault(); if (u) openUrl(u); };
  }
}

function wire(view) {
  view.addEventListener("click", (e) => {
    const c = e.target.closest("[data-copy]");
    if (c) { e.preventDefault(); copy(c.dataset.copy); return; }
    const u = e.target.closest("[data-u]");
    if (u) { e.preventDefault(); openUrl(u.dataset.u); }
  });
}

function packTile(lp) {
  const sub = [lp.riskZh, lp.safeChecks.length ? `${lp.safeChecks.length} 项核查` : ""].filter(Boolean).join(" · ");
  return html`<a class="tile" href="#/learn/pack/${encodeURIComponent(lp.id)}" style="aspect-ratio:1.68" title="${lp.summary}">
    <div class="bg" style="background:${gradient(lp.hue, 44, 15)}"></div>
    <b>${lp.title}</b><small>${sub || lp.id}</small><div class="art">${icon(lp.icon)}</div></a>`;
}

function skillTile(ls) {
  const shortOrigin = ls.origin === "omp-public-owasp" ? "OWASP 标准" : ls.origin === "hackerone-curated" ? "HackerOne 精选" : (ls.originZh || ls.statusZh);
  return html`<a class="tile" href="#/learn/skill/${encodeURIComponent(ls.slug)}" style="aspect-ratio:1.65" title="${ls.vulnClass}">
    <div class="bg" style="background:${gradient(ls.hue, 40, 14)}"></div>
    <b>${ls.title}</b><small>${shortOrigin}</small><div class="art">${icon(ls.icon)}</div></a>`;
}

function platTile(p) {
  const hue = hueFor(p.id);
  return html`<a class="tile" href="#/learn/p/${p.id}" style="aspect-ratio:1.7">
    <div class="bg" style="background:${gradient(hue, 44, 16)}"></div>
    <b>${p.name}</b><small>${kindZh(p.kind)} · ${levelZh(p.level)}</small><div class="art">${icon(p.icon || "lucide:graduation-cap")}</div></a>`;
}

function toolTile(t) {
  const hue = hueFor(t.category + t.id);
  return html`<a class="tile" href="#/learn/t/${t.id}" style="aspect-ratio:2.2">
    <div class="bg" style="background:${gradient(hue, 34, 14)}"></div>
    <b>${t.name}</b><small>${toolCatZh(t.category)}</small><div class="art">${icon(t.icon || "lucide:wrench")}</div></a>`;
}

function devoxUnavailable(msg = "离线知识库暂未挂载") {
  return html`<div class="empty">${icon("lucide:database")}<b>${msg}</b>
    请确认本机 Devox 离线知识库已就绪。你仍可随时浏览「训练平台」「安全工具」与「按分类练手」。</div>`;
}

// ------------------------------------------------------------------ 实战武库总览
export async function learnHome({ view, query, isCurrent }) {
  const autoPack = query.get("pack") || "";
  if (autoPack) {
    go("/learn/pack/" + encodeURIComponent(autoPack));
    return;
  }

  let rawTab = query.get("t") || "packs";
  if (rawTab === "basics") rawTab = query.get("sub") || "platforms";
  if (rawTab === "tools_md") {
    go("/learn/handbook");
    return;
  }
  const tab = ["packs", "skills", "h1", "rag", "platforms", "tools", "practice"].includes(rawTab) ? rawTab : "packs";

  view.className = "view";
  let d = DATA, zh = DEVOX_ZH, ov = OV_CACHE;
  if (!d || !zh || !ov) {
    view.innerHTML = String(html`
      <div style="padding:10px 0 6px">
        <div class="eyebrow">实战武库</div>
        <h1 class="h-xl" style="font-size:44px">排查专题、攻防方法与靶场手册</h1>
        <p class="lead" style="margin-top:8px">涵盖标准化漏洞排查路由、精选实战测试技能、HackerOne 历史披露案例、CWE 根因知识库，以及训练平台与安全工具速查指南。</p>
      </div>
      <div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:16px;margin-top:26px">
        ${Array.from({ length: 8 }, () => raw('<div class="skeleton" style="aspect-ratio:1.68;border-radius:12px"></div>'))}
      </div>`);
    [d, zh, ov] = await Promise.all([
      learnData(),
      devoxZh(),
      devoxOverview(),
    ]);
    if (!isCurrent()) return;
  }

  const packs = (ov?.packs || []).map((p) => localizedPack(p, zh));
  const skills = (ov?.skills || []).map((s) => localizedSkill(s, zh));

  const tabs = [
    ["packs", "排查专题", ov?.available ? (ov.packs_count ?? packs.length) : "—"],
    ["skills", "实战技能", ov?.available ? (ov.skills_count ?? skills.length) : "—"],
    ["h1", "历史案例", ov?.available ? fmtCompact(ov.h1_count ?? 0) : "—"],
    ["rag", "根因知识", ov?.available ? fmtCompact(ov.extractions_count ?? 0) : "—"],
    ["platforms", "训练平台", d.platforms.length],
    ["tools", "安全工具", d.tools.length],
    ["practice", "按分类练手", Object.keys(d.practice_by_category).length],
  ];

  view.className = "view";
  view.innerHTML = String(html`
    <div style="padding:10px 0 6px">
      <div class="eyebrow">实战武库</div>
      <h1 class="h-xl" style="font-size:44px">排查专题、攻防方法与靶场手册</h1>
      <p class="lead" style="margin-top:8px">涵盖标准化漏洞排查路由、精选实战测试技能、HackerOne 历史披露案例、CWE 根因知识库，以及训练平台与安全工具速查指南。</p>
    </div>
    <div class="pills" style="margin:18px 0 8px">${tabs.map(([k, l, n]) =>
      html`<a class="${tab === k ? "on" : ""}" href="#/learn?t=${k}">${l}<span class="n">${n}</span></a>`)}</div>
    <div id="l-body"></div>`);

  const body = $("#l-body", view);

  if (tab === "packs") {
    if (!ov?.available) {
      body.innerHTML = String(devoxUnavailable());
    } else if (!packs.length) {
      body.innerHTML = String(html`<div class="empty">${icon("lucide:layers")}<b>暂无排查专题</b></div>`);
    } else {
      const groups = zh?.pack_groups || [];
      const used = new Set();
      const blocks = groups.map((g) => {
        const items = packs.filter((p) => p.group === g.key);
        items.forEach((p) => used.add(p.id));
        if (!items.length) return "";
        return html`<div class="section-title"><h2>${g.title}</h2><span>${items.length} 项 · ${g.subtitle}</span></div>
          <div class="tiles">${items.map(packTile)}</div>`;
      });
      const rest = packs.filter((p) => !used.has(p.id));
      if (rest.length) {
        blocks.push(html`<div class="section-title"><h2>其他排查专题</h2><span>${rest.length} 项</span></div>
          <div class="tiles">${rest.map(packTile)}</div>`);
      }
      body.innerHTML = String(html`${blocks}`);
    }
  } else if (tab === "skills") {
    if (!ov?.available) {
      body.innerHTML = String(devoxUnavailable());
    } else if (!skills.length) {
      body.innerHTML = String(html`<div class="empty">${icon("lucide:wrench")}<b>暂无实战技能</b></div>`);
    } else {
      const groups = zh?.skill_groups || [];
      const used = new Set();
      const blocks = groups.map((g) => {
        const items = skills.filter((s) => s.group === g.key);
        items.forEach((s) => used.add(s.slug));
        if (!items.length) return "";
        return html`<div class="section-title"><h2>${g.title}</h2><span>${items.length} 项 · ${g.subtitle}</span></div>
          <div class="tiles">${items.map(skillTile)}</div>`;
      });
      const rest = skills.filter((s) => !used.has(s.slug));
      if (rest.length) {
        blocks.push(html`<div class="section-title"><h2>其他方法技能</h2><span>${rest.length} 项</span></div>
          <div class="tiles">${rest.map(skillTile)}</div>`);
      }
      body.innerHTML = String(html`${blocks}`);
    }
  } else if (tab === "h1") {
    if (!ov?.available) {
      body.innerHTML = String(devoxUnavailable());
    } else {
      const cats = [...new Set(packs.flatMap((p) => p.classes).filter(Boolean))];
      body.innerHTML = String(html`
        <div class="filters" style="padding:12px 0 14px">
          <label class="search-box" style="flex:1 1 340px;max-width:560px">${icon("lucide:search")}<input id="h1-q" value="${query.get("q") || ""}" placeholder="搜索案例标题、厂商、组件或弱点（支持中英文如：越权、SSRF、OAuth）…" autocomplete="off"></label>
          <select class="chipf" id="h1-cat"><option value="">全部分类</option>${cats.map((c) => html`<option value="${c}">${classLabel(zh, c)}</option>`)}</select>
          <button class="btn primary" id="h1-go">${icon("lucide:search")}检索</button>
        </div>
        <div id="h1-res"></div>`);
      const paintH1Rows = (out, rows) => {
        if (!rows?.length) {
          out.innerHTML = String(html`<div class="empty">${icon("lucide:search-x")}<b>未找到匹配的历史案例</b>尝试换一个漏洞类型、CWE 或厂商关键词。</div>`);
          return;
        }
        out.innerHTML = String(html`<div class="xl">${rows.map((r) => {
          const sev = normSev(r.severity);
          const hue = hueFor(r.vuln_family || r.program || r.report_id);
          const niceTitle = (r.title && !/^HackerOne Report #\d+$/i.test(r.title.trim())) ? r.title : (r.headline || r.title || `#${r.report_id}`);
          return html`<a class="x" href="#/learn/h1/${encodeURIComponent(r.report_id)}">
            <div class="src" style="background:${gradient(hue, 44, 16)};color:#fff">${icon("lucide:file-text")}</div>
            <div class="bd">
              <b>${niceTitle}</b>
              <div class="m">
                <span class="mono">#${r.report_id}</span>
                ${sev ? sevBadge(sev, null) : (r.severity ? html`<span>${r.severity}</span>` : "")}
                ${r.program ? html`<span>${icon("lucide:building-2")}${r.program}</span>` : ""}
                ${r.vuln_family ? html`<span>${icon("lucide:tags")}${classLabel(zh, r.vuln_family)}</span>` : ""}
                ${r.weakness ? html`<span>${r.weakness}</span>` : ""}
                ${r.disclosed_at ? html`<span>${icon("lucide:calendar")}${fmtDate(r.disclosed_at)}</span>` : ""}
              </div>
              ${r.affected_component ? html`<p class="mono" style="font-size:12px">组件：${r.affected_component}</p>` : ""}
            </div>
            <div class="ac"><span class="btn sm">${icon("lucide:arrow-right")}详情</span></div>
          </a>`;
        })}</div>`);
      };
      const runH1 = async () => {
        const q = $("#h1-q", body).value.trim();
        const catVal = $("#h1-cat", body).value;
        const out = $("#h1-res", body);
        if (!q && !catVal && H1_DEFAULT_CACHE) {
          paintH1Rows(out, H1_DEFAULT_CACHE);
          return;
        }
        out.innerHTML = '<div style="padding:30px;text-align:center"><span class="loader"></span></div>';
        try {
          const rows = await invoke("devox_search_h1", { query: q, category: catVal || null, limit: 50 });
          if (!q && !catVal && rows?.length) H1_DEFAULT_CACHE = rows;
          if (!isCurrent()) return;
          paintH1Rows(out, rows);
        } catch (err) {
          out.innerHTML = String(html`<div class="empty">${icon("lucide:triangle-alert")}<b>检索失败</b>${String(err)}</div>`);
        }
      };
      $("#h1-go", body).onclick = runH1;
      $("#h1-cat", body).onchange = runH1;
      $("#h1-q", body).addEventListener("keydown", (e) => e.key === "Enter" && runH1());
      runH1();
    }
  } else if (tab === "rag") {
    if (!ov?.available) {
      body.innerHTML = String(devoxUnavailable());
    } else {
      const hotTopics = [
        ["SSRF", "SSRF"], ["SQL injection", "SQL 注入"], ["BOLA", "越权 BOLA"],
        ["deserialization", "反序列化"], ["race condition", "条件竞争"],
        ["path traversal", "路径遍历"], ["XSS", "跨站脚本 XSS"], ["authentication bypass", "认证绕过"],
      ];
      body.innerHTML = String(html`
        <div class="filters" style="padding:12px 0 8px">
          <label class="search-box" style="flex:1 1 360px;max-width:580px">${icon("lucide:search")}<input id="rag-q" value="${query.get("q") || ""}" placeholder="检索根因、前置条件、误报特征或绕过手法（如 CWE-918、越权、反序列化）…" autocomplete="off"></label>
          <button class="btn primary" id="rag-go">${icon("lucide:search")}全文检索</button>
        </div>
        <div class="filters" style="padding:0 0 14px">
          <span class="faint" style="font-size:12px">快速切入：</span>
          ${hotTopics.map(([q, label]) => html`<button type="button" class="chipf" data-rag-hot="${q}">${label}</button>`)}
        </div>
        <div id="rag-res"></div>`);
      const paintRagRows = (out, rows) => {
        if (!rows?.length) {
          out.innerHTML = String(html`<div class="empty">${icon("lucide:search-x")}<b>未找到匹配的根因条目</b>尝试输入 CWE 编号或英文/中文漏洞类型。</div>`);
          return;
        }
        out.innerHTML = String(html`<div class="xl">${rows.map((x) => {
          const hue = hueFor(x.cwe_id || x.vuln_class || x.extraction_id);
          return html`<a class="x" href="#/learn/rag/${encodeURIComponent(x.extraction_id)}">
            <div class="src" style="background:${gradient(hue, 40, 14)};color:#fff">${icon("lucide:microscope")}</div>
            <div class="bd">
              <b>${x.title || x.vuln_class || x.extraction_id}</b>
              <div class="m">
                ${x.cwe_id ? html`<span class="mono">${x.cwe_id}</span>` : ""}
                ${x.vuln_class ? html`<span>${icon("lucide:tags")}${classLabel(zh, x.vuln_class)}</span>` : ""}
              </div>
              ${x.root_cause ? html`<p>${x.root_cause}</p>` : ""}
            </div>
            <div class="ac"><span class="btn sm">${icon("lucide:arrow-right")}详情</span></div>
          </a>`;
        })}</div>`);
      };
      const runRag = async () => {
        const q = $("#rag-q", body).value.trim();
        const out = $("#rag-res", body);
        if (!q && RAG_DEFAULT_CACHE) {
          paintRagRows(out, RAG_DEFAULT_CACHE);
          return;
        }
        out.innerHTML = '<div style="padding:30px;text-align:center"><span class="loader"></span></div>';
        try {
          const rows = await invoke("devox_search_rag", { query: q, limit: 35 });
          if (!q && rows?.length) RAG_DEFAULT_CACHE = rows;
          if (!isCurrent()) return;
          paintRagRows(out, rows);
        } catch (err) {
          out.innerHTML = String(html`<div class="empty">${icon("lucide:triangle-alert")}<b>检索失败</b>${String(err)}</div>`);
        }
      };
      $("#rag-go", body).onclick = runRag;
      $("#rag-q", body).addEventListener("keydown", (e) => e.key === "Enter" && runRag());
      $$("[data-rag-hot]", body).forEach((b) => (b.onclick = () => { $("#rag-q", body).value = b.dataset.ragHot; runRag(); }));
      runRag();
    }
  } else if (tab === "platforms") {
    const kinds = [...new Set(d.platforms.map((p) => p.kind))];
    body.innerHTML = String(html`${kinds.map((k) => html`<div class="section-title"><h2>${kindZh(k)}</h2></div>
      <div class="tiles">${d.platforms.filter((p) => p.kind === k).map(platTile)}</div>`)}`);
  } else if (tab === "tools") {
    const toolCats = [...new Set(d.tools.map((t) => t.category))];
    const hasHb = Boolean(ov?.tool_exercises_md);
    body.innerHTML = String(html`
      ${hasHb ? html`<div class="quick" style="margin:14px 0 4px">
        <a href="#/learn/handbook"><span class="sq" style="background:${gradient(198)}">${icon("lucide:scroll-text", "l")}</span>本地靶场工具对照手册（NovaCorp 三层实验场）<span class="n">查看 →</span></a>
      </div>` : ""}
      ${toolCats.map((k) => html`<div class="section-title"><h2>${toolCatZh(k)}</h2></div>
        <div class="tiles">${d.tools.filter((t) => t.category === k).map(toolTile)}</div>`)}`);
  } else {
    const plat = Object.fromEntries(d.platforms.map((p) => [p.id, p]));
    const hasHb = Boolean(ov?.tool_exercises_md);
    body.innerHTML = String(html`
      ${hasHb ? html`<div class="quick" style="margin:14px 0 16px">
        <a href="#/learn/handbook"><span class="sq" style="background:${gradient(198)}">${icon("lucide:scroll-text", "l")}</span>本地靶场工具对照手册（NovaCorp 实验场）<span class="n">查看 →</span></a>
        <a href="#/arena"><span class="sq" style="background:${gradient(342)}">${icon("lucide:swords", "l")}</span>打开攻防演练控制台（CyberRange + Vulhub）<span class="n">进入 →</span></a>
      </div>` : ""}
      <div class="cols" style="grid-template-columns:repeat(auto-fill,minmax(340px,1fr))">${Object.entries(d.practice_by_category).map(([slug, items]) => html`
        <div class="box"><h3><a href="#/c/${slug}" style="color:inherit">${catName(slug)}</a><span class="right">${items.length}</span></h3>
        <div class="ref-list">${items.map((it) => html`<a href="#" data-u="${it.url}">${icon(plat[it.platform]?.icon || "lucide:flask-conical", "s")}<span class="u" style="color:var(--text)">${it.name}</span><span class="tg"><span>${plat[it.platform]?.name || it.platform}</span></span></a>`)}</div></div>`)}</div>`);
  }
  wire(view);
}

// ------------------------------------------------------------------ 排查专题整页 Hero 详情
export async function learnPack({ view, params, isCurrent }) {
  const id = params[0];
  const key = String(id || "").toLowerCase();
  view.className = "view flush";
  let zh = DEVOX_ZH;
  let res = PACK_CACHE.get(key);
  if (!zh || !res) {
    view.innerHTML = String(html`<div class="hero"><div class="bg skeleton" style="border-radius:0"></div></div>`);
    [zh, res] = await Promise.all([
      devoxZh(),
      res ? Promise.resolve(res) : invoke("devox_pack", { id }).catch((e) => ({ _err: e })),
    ]);
    if (res?.pack) PACK_CACHE.set(key, res);
    if (!isCurrent()) return;
  }
  if (res?._err || !res?.pack) {
    view.innerHTML = String(html`<div class="empty" style="padding-top:120px">${icon("lucide:layers")}<b>未找到排查专题“${id}”</b>
      <div style="margin-top:14px"><a class="btn" href="#/learn?t=packs">返回实战武库</a></div></div>`);
    return;
  }

  const lp = localizedPack(res.pack, zh);
  const p = res.pack;
  const skills = (res.related_skills || []).map((s) => localizedSkill(s, zh));
  const h1s = res.sample_h1 || [];
  const pathTokens = p.signals?.pathTokens || [];
  const queryTokens = p.signals?.queryTokens || [];

  view.innerHTML = String(html`
    <div class="hero">
      <div class="bg" style="background:${gradient(lp.hue, 42, 10)}"></div>
      <div class="art icon" style="background:${gradient(lp.hue, 56, 24)}">${icon(lp.icon)}</div>
      <div class="meta">
        <div class="eyebrow" style="color:rgba(255,255,255,.82)">排查专题 · ${lp.riskZh || "标准核验"}</div>
        <div class="title">${lp.title}</div>
        <div class="line"><span>${lp.origTitle}</span><span class="dotsep"></span><span class="mono">${lp.id}</span></div>
        <div class="line" style="margin-top:4px">
          ${lp.classesZh.map((c) => html`<span class="tag" style="background:rgba(0,0,0,.35);cursor:default">${c}</span>`)}
          ${lp.capsZh.map((c) => html`<span class="tag" style="background:rgba(0,0,0,.25);cursor:default">${c}</span>`)}
        </div>
      </div>
    </div>
    <div class="under-hero" style="--hero-fade:linear-gradient(180deg, hsl(${lp.hue} 40% 14% / .6), transparent)">
      <div class="actions">
        <button class="play" id="pk-arena" title="在演练控制台开展实战验证">${icon("lucide:play")}</button>
        <button class="btn accent" id="pk-ask">${icon("lucide:sparkles")}向 AI 深入提问</button>
        <a class="btn" href="#/learn?t=h1&q=${encodeURIComponent(lp.classes[0] || lp.id)}">${icon("lucide:search")}检索同类 H1 案例</a>
        <a class="btn" href="#/learn?t=packs">${icon("lucide:chevron-left")}返回排查专题</a>
      </div>
      <div style="padding:8px 28px 32px">
        <div class="cols">
          <div>
            <div class="box tint" style="--h:hsl(${lp.hue} 60% 48%)">
              <h3>${icon("lucide:book-open")}专题概览与特征信号</h3>
              <p class="desc">${lp.summary}</p>
              ${pathTokens.length ? html`<div class="eyebrow" style="margin:14px 0 6px">常见接口路径信号</div>
                <div class="tags">${pathTokens.slice(0, 14).map((t) => html`<span class="tag mono" style="cursor:default">${t}</span>`)}</div>` : ""}
              ${queryTokens.length ? html`<div class="eyebrow" style="margin:12px 0 6px">常见查询参数特征</div>
                <div class="tags">${queryTokens.slice(0, 12).map((t) => html`<span class="tag mono" style="cursor:default">${t}</span>`)}</div>` : ""}
            </div>

            ${lp.safeChecks.length ? html`<div class="box">
              <h3>${icon("lucide:list-checks")}无害化核查步骤<span class="right">Safe Checks</span></h3>
              <div class="steps">${lp.safeChecks.map((s) => html`<div class="step"><div><b>${s}</b></div></div>`)}</div>
            </div>` : ""}

            <div class="cols" style="grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:14px;margin-top:14px">
              ${lp.positiveControls.length ? html`<div class="box" style="margin:0">
                <h3>${icon("lucide:badge-check")}正例基线对照<span class="right">Positive</span></h3>
                <ul class="bul">${lp.positiveControls.map((x) => html`<li>${x}</li>`)}</ul>
              </div>` : ""}
              ${lp.negativeControls.length ? html`<div class="box" style="margin:0">
                <h3>${icon("lucide:shield-check")}反例排除对照<span class="right">Negative</span></h3>
                <ul class="bul">${lp.negativeControls.map((x) => html`<li>${x}</li>`)}</ul>
              </div>` : ""}
            </div>

            ${lp.stopConditions.length ? html`<div class="box kev-box" style="margin-top:14px">
              <h3>${icon("lucide:shield-alert")}停止条件与安全红线<span class="right">Stop Conditions</span></h3>
              <ul class="bul">${lp.stopConditions.map((x) => html`<li>${x}</li>`)}</ul>
            </div>` : ""}
          </div>

          <div>
            ${lp.checkerRequirements.length ? html`<div class="box">
              <h3>${icon("lucide:check-check")}核验门禁要求</h3>
              <ul class="bul">${lp.checkerRequirements.map((x) => html`<li>${x}</li>`)}</ul>
            </div>` : ""}

            ${skills.length ? html`<div class="box">
              <h3>${icon("lucide:wrench")}关联实战技能<span class="right">${skills.length}</span></h3>
              <div class="ref-list">${skills.map((s) => html`<a href="#/learn/skill/${encodeURIComponent(s.slug)}">
                ${icon(s.icon, "s")}<span class="u" style="color:var(--text)">${s.title}</span></a>`)}</div>
            </div>` : ""}

            ${h1s.length ? html`<div class="box">
              <h3>${icon("lucide:file-text")}关联披露案例<span class="right">${h1s.length}</span></h3>
              <div class="ref-list">${h1s.map((h) => html`<a href="#/learn/h1/${encodeURIComponent(h.report_id)}">
                ${icon("lucide:arrow-up-right", "s")}<span class="u" style="color:var(--text)">${h.title || h.headline || h.report_id}</span>
                <span class="tg">${h.program ? html`<span>${h.program}</span>` : ""}</span></a>`)}</div>
            </div>` : ""}
          </div>
        </div>
      </div>
    </div>`);

  $("#pk-arena", view).onclick = () => go("/arena");
  $("#pk-ask", view).onclick = () => askAbout(`请结合本地知识库，针对「${lp.title}」（${lp.origTitle}）拆解一条实战排查与防御加固思路，并给出典型误报排除要点。`);
  wire(view);
}

// ------------------------------------------------------------------ 实战技能整页 Hero 详情
export async function learnSkill({ view, params, isCurrent }) {
  const slug = params[0];
  const key = String(slug || "").toLowerCase();
  view.className = "view flush";
  let zh = DEVOX_ZH;
  let res = SKILL_CACHE.get(key);
  if (!zh || !res) {
    view.innerHTML = String(html`<div class="hero"><div class="bg skeleton" style="border-radius:0"></div></div>`);
    [zh, res] = await Promise.all([
      devoxZh(),
      res ? Promise.resolve(res) : invoke("devox_skill", { id: slug }).catch((e) => ({ _err: e })),
    ]);
    if (res?.skill) SKILL_CACHE.set(key, res);
    if (!isCurrent()) return;
  }
  if (res?._err || !res?.skill) {
    view.innerHTML = String(html`<div class="empty" style="padding-top:120px">${icon("lucide:wrench")}<b>未找到实战技能“${slug}”</b>
      <div style="margin-top:14px"><a class="btn" href="#/learn?t=skills">返回实战技能</a></div></div>`);
    return;
  }

  const ls = localizedSkill(res.skill, zh);
  const h1s = res.related_h1 || [];
  let showOrig = false;

  const paint = () => {
    const title = showOrig ? ls.origTitle : ls.title;
    const vulnClass = showOrig ? ls.origVulnClass : ls.vulnClass;
    const app = showOrig ? ls.origApplicability : ls.applicability;
    const steps = showOrig ? ls.origSteps : ls.steps;
    const verify = showOrig ? ls.origVerification : ls.verification;
    const fp = showOrig ? ls.origFalsePositives : ls.falsePositives;
    const stop = showOrig ? ls.origStopConditions : ls.stopConditions;

    view.innerHTML = String(html`
      <div class="hero">
        <div class="bg" style="background:${gradient(ls.hue, 40, 10)}"></div>
        <div class="art icon" style="background:${gradient(ls.hue, 54, 22)}">${icon(ls.icon)}</div>
        <div class="meta">
          <div class="eyebrow" style="color:rgba(255,255,255,.82)">实战技能 · ${ls.originZh} · ${ls.statusZh}</div>
          <div class="title">${title}</div>
          <div class="line"><span>${vulnClass}</span></div>
        </div>
      </div>
      <div class="under-hero" style="--hero-fade:linear-gradient(180deg, hsl(${ls.hue} 40% 14% / .6), transparent)">
        <div class="actions">
          <button class="btn accent" id="sk-ask">${icon("lucide:sparkles")}向 AI 追问实战案例</button>
          <button class="btn" id="sk-toggle">${icon("lucide:languages")}${showOrig ? "切换回中文精译" : "查看英文原文"}</button>
          <a class="btn" href="#/learn?t=skills">${icon("lucide:chevron-left")}返回实战技能</a>
        </div>
        <div style="padding:8px 28px 32px">
          <div class="cols">
            <div>
              ${app ? html`<div class="box tint" style="--h:hsl(${ls.hue} 60% 48%)">
                <h3>${icon("lucide:target")}适用场景与前置条件</h3>
                <p class="desc">${app}</p>
              </div>` : ""}
              ${steps ? html`<div class="box">
                <h3>${icon("lucide:list-checks")}实战核查步骤</h3>
                <div class="md">${raw(renderMdSafe(steps))}</div>
              </div>` : ""}
              ${verify ? html`<div class="box">
                <h3>${icon("lucide:badge-check")}验证判定标准</h3>
                <p class="desc s" style="white-space:pre-line">${verify}</p>
              </div>` : ""}
            </div>
            <div>
              ${fp ? html`<div class="box">
                <h3>${icon("lucide:triangle-alert")}误报排除要点</h3>
                <p class="desc s" style="white-space:pre-line">${fp}</p>
              </div>` : ""}
              ${stop ? html`<div class="box">
                <h3>${icon("lucide:shield-alert")}停止边界与溯源</h3>
                <p class="desc s" style="white-space:pre-line">${stop}</p>
              </div>` : ""}
              ${h1s.length ? html`<div class="box">
                <h3>${icon("lucide:file-text")}关联披露案例<span class="right">${h1s.length}</span></h3>
                <div class="ref-list">${h1s.map((h) => html`<a href="#/learn/h1/${encodeURIComponent(h.report_id)}">
                  ${icon("lucide:arrow-up-right", "s")}<span class="u" style="color:var(--text)">${h.title || h.headline || h.report_id}</span>
                  <span class="tg">${h.program ? html`<span>${h.program}</span>` : ""}</span></a>`)}</div>
              </div>` : ""}
            </div>
          </div>
        </div>
      </div>`);
    wireMd(view);
    $("#sk-toggle", view).onclick = () => { showOrig = !showOrig; paint(); };
    $("#sk-ask", view).onclick = () => askAbout(`请结合「${ls.title}」这项测试技能，说明在白盒代码审计与黑盒渗透中各自最容易踩的坑和高效验证方法。`);
  };

  paint();
  wire(view);
}

// ------------------------------------------------------------------ HackerOne 历史案例整页 Hero + 一键翻译缓存
export async function learnH1Detail({ view, params, isCurrent }) {
  const reportId = params[0];
  view.className = "view flush";
  view.innerHTML = String(html`<div class="hero"><div class="bg skeleton" style="border-radius:0"></div></div>`);

  const cacheKey = `h1:${reportId}`;
  const [zh, r, cachedTr] = await Promise.all([
    devoxZh(),
    invoke("devox_h1_detail", { reportId: String(reportId) }).catch((e) => ({ _err: e })),
    invoke("translate_cached", { key: cacheKey }).catch(() => null),
  ]);
  if (!isCurrent()) return;
  if (r?._err || !r?.report_id) {
    view.innerHTML = String(html`<div class="empty" style="padding-top:120px">${icon("lucide:file-text")}<b>未找到案例 #${reportId}</b>
      <div style="margin-top:14px"><a class="btn" href="#/learn?t=h1">返回历史案例</a></div></div>`);
    return;
  }

  const fieldOrder = [
    "summary", "root_cause", "preconditions", "actors", "operation",
    "discovery_method", "reproduction", "proof", "impact", "mitigation",
    "false_positive_notes", "trust_boundary", "excerpts_text",
  ];
  const presentFields = fieldOrder.filter((k) => r[k] && String(r[k]).trim());
  const hue = hueFor(r.vuln_family || r.program || r.report_id);
  const sev = normSev(r.severity);

  let tr = cachedTr?.fields ? cachedTr : null;
  let showZh = Boolean(tr);
  let translating = false;

  const paint = () => {
    const tf = showZh && tr?.fields ? tr.fields : {};
    const dispTitle = tf.title || r.title || r.headline || `#${r.report_id}`;
    const dispWeakness = tf.weakness || r.weakness;

    view.innerHTML = String(html`
      <div class="hero">
        <div class="bg" style="background:${gradient(hue, 40, 10)}"></div>
        <div class="art icon" style="background:${gradient(hue, 54, 22)}">${icon("lucide:file-text")}</div>
        <div class="meta">
          <div class="eyebrow" style="color:rgba(255,255,255,.82)">HackerOne 历史披露案例 · #${r.report_id}${tr && showZh ? " · 中文译文（已缓存）" : ""}</div>
          <div class="title sel">${dispTitle}</div>
          <div class="line">
            ${sev ? sevBadge(sev, null) : ""}
            ${r.program ? html`<b>${r.program}</b>` : ""}
            ${r.vuln_family ? html`<span class="dotsep"></span><span>${classLabel(zh, r.vuln_family)}</span>` : ""}
            ${dispWeakness ? html`<span class="dotsep"></span><span>${dispWeakness}</span>` : ""}
            ${r.disclosed_at ? html`<span class="dotsep"></span><span>披露于 ${fmtDate(r.disclosed_at)}</span>` : ""}
          </div>
        </div>
      </div>
      <div class="under-hero" style="--hero-fade:linear-gradient(180deg, hsl(${hue} 40% 14% / .6), transparent)">
        <div class="actions">
          ${tr
            ? html`<button class="btn primary" id="h1-tr-toggle">${icon("lucide:languages")}${showZh ? "查看英文原文" : "切换中文译文"}</button>
                <button class="btn" id="h1-tr-run" ${translating ? "disabled" : ""}>${translating ? html`<span class="loader" style="width:14px;height:14px"></span> 翻译中…` : html`${icon("lucide:refresh-cw")}重新翻译`}</button>`
            : html`<button class="btn accent" id="h1-tr-run" ${translating ? "disabled" : ""}>${translating ? html`<span class="loader" style="width:14px;height:14px"></span> 正在调用 AI 翻译并缓存…` : html`${icon("lucide:languages")}一键翻译并缓存`}</button>`}
          ${r.url ? html`<button class="btn" data-u="${r.url}">${icon("lucide:external-link")}原始披露页</button>` : ""}
          <button class="btn" id="h1-ask">${icon("lucide:sparkles")}问 AI 剖析</button>
          <a class="btn" href="#/learn?t=h1">${icon("lucide:chevron-left")}返回历史案例</a>
          ${tr?.at ? html`<span class="faint mono" style="margin-left:auto;font-size:11.5px">本地译文缓存 · ${ago(tr.at)} · ${tr.provider || "AI"}</span>` : ""}
        </div>
        <div style="padding:8px 28px 32px">
          <div class="cols">
            <div>
              ${presentFields.length ? presentFields.map((k) => {
                const label = zh?.h1_field_zh?.[k] || k;
                const val = tf[k] || r[k];
                return html`<div class="box ${k === "summary" ? "tint" : ""}" style="${k === "summary" ? `--h:hsl(${hue} 60% 48%)` : ""}">
                  <h3>${icon(k === "root_cause" ? "lucide:microscope" : k === "mitigation" ? "lucide:shield-check" : "lucide:file-text")}${label}</h3>
                  <div class="md">${raw(renderMdSafe(val))}</div>
                </div>`;
              }) : html`<div class="empty">${icon("lucide:file-text")}<b>该案例暂无扩展正文</b>可点击上方按钮查看原始披露页面。</div>`}
            </div>
            <div>
              <div class="box">
                <h3>${icon("lucide:fingerprint")}案例元数据</h3>
                <dl class="kv">
                  <dt>报告编号</dt><dd class="mono">#${r.report_id}</dd>
                  ${r.program ? html`<dt>目标项目</dt><dd>${r.program}</dd>` : ""}
                  ${r.vuln_family ? html`<dt>漏洞家族</dt><dd>${classLabel(zh, r.vuln_family)}</dd>` : ""}
                  ${dispWeakness ? html`<dt>弱点类别</dt><dd>${dispWeakness}</dd>` : ""}
                  ${r.affected_component ? html`<dt>受影响组件</dt><dd class="mono">${r.affected_component}</dd>` : ""}
                  ${r.affected_versions ? html`<dt>受影响版本</dt><dd class="mono">${r.affected_versions}</dd>` : ""}
                  ${r.disclosed_at ? html`<dt>披露时间</dt><dd class="mono">${fmtDate(r.disclosed_at)}</dd>` : ""}
                </dl>
              </div>
              ${Array.isArray(r.keywords) && r.keywords.length ? html`<div class="box">
                <h3>${icon("lucide:tags")}特征关键词</h3>
                <div class="tags">${r.keywords.slice(0, 18).map((kw) => html`<span class="tag" style="cursor:default">${kw}</span>`)}</div>
              </div>` : ""}
            </div>
          </div>
        </div>
      </div>`);

    wireMd(view);
    const tgl = $("#h1-tr-toggle", view);
    if (tgl) tgl.onclick = () => { showZh = !showZh; paint(); };
    const runBtn = $("#h1-tr-run", view);
    if (runBtn) {
      runBtn.onclick = async () => {
        if (translating) return;
        translating = true;
        paint();
        const payload = { title: r.title || r.headline || "" };
        if (r.weakness) payload.weakness = r.weakness;
        for (const k of presentFields) {
          if (k !== "excerpts_text") payload[k] = String(r[k]).slice(0, 2200);
        }
        try {
          tr = await invoke("translate_content", { key: cacheKey, kind: "HackerOne 漏洞披露案例", fields: payload, force: Boolean(tr) });
          if (!isCurrent()) return;
          showZh = true;
          toast("已翻译为中文并永久缓存到本地库");
        } catch (err) {
          toast("翻译失败：" + String(err));
        } finally {
          translating = false;
          if (isCurrent()) paint();
        }
      };
    }
    $("#h1-ask", view).onclick = () => askAbout(`请帮我用中文深度复盘 HackerOne 案例 #${r.report_id}（${r.title || ""}），重点拆解其漏洞成因、利用链路以及同类产品的排查要点。`);
  };

  paint();
  wire(view);
}

// ------------------------------------------------------------------ 根因知识库整页 Hero + 一键翻译缓存
export async function learnRagDetail({ view, params, isCurrent }) {
  const id = params[0];
  view.className = "view flush";
  view.innerHTML = String(html`<div class="hero"><div class="bg skeleton" style="border-radius:0"></div></div>`);

  const cacheKey = `rag:${id}`;
  const [zh, x, cachedTr] = await Promise.all([
    devoxZh(),
    invoke("devox_rag_detail", { id: String(id) }).catch((e) => ({ _err: e })),
    invoke("translate_cached", { key: cacheKey }).catch(() => null),
  ]);
  if (!isCurrent()) return;
  if (x?._err || !x?.extraction_id) {
    view.innerHTML = String(html`<div class="empty" style="padding-top:120px">${icon("lucide:microscope")}<b>未找到根因条目 ${id}</b>
      <div style="margin-top:14px"><a class="btn" href="#/learn?t=rag">返回根因知识库</a></div></div>`);
    return;
  }

  const hue = hueFor(x.cwe_id || x.vuln_class || x.extraction_id);
  const sections = [
    ["root_cause", "漏洞根因", "lucide:microscope"],
    ["preconditions", "前置条件", "lucide:list-checks"],
    ["discovery_method", "发现与排查方法", "lucide:scan-search"],
    ["bypass_technique", "绕过手法", "lucide:swords"],
    ["false_positive_conditions", "误报排除条件", "lucide:shield-check"],
  ].filter(([k]) => x[k] && String(x[k]).trim());

  let tr = cachedTr?.fields ? cachedTr : null;
  let showZh = Boolean(tr);
  let translating = false;

  const paint = () => {
    const tf = showZh && tr?.fields ? tr.fields : {};
    const dispTitle = tf.title || x.title || x.vuln_class || x.extraction_id;

    view.innerHTML = String(html`
      <div class="hero">
        <div class="bg" style="background:${gradient(hue, 40, 10)}"></div>
        <div class="art icon" style="background:${gradient(hue, 54, 22)}">${icon("lucide:microscope")}</div>
        <div class="meta">
          <div class="eyebrow" style="color:rgba(255,255,255,.82)">根因知识库${x.cwe_id ? ` · ${x.cwe_id}` : ""}${tr && showZh ? " · 中文译文（已缓存）" : ""}</div>
          <div class="title sel">${dispTitle}</div>
          <div class="line">
            ${x.vuln_class ? html`<span>${classLabel(zh, x.vuln_class)}</span>` : ""}
            ${x.source_name ? html`<span class="dotsep"></span><span>${x.source_name}</span>` : ""}
            ${x.published_date ? html`<span class="dotsep"></span><span>${fmtDate(x.published_date)}</span>` : ""}
          </div>
        </div>
      </div>
      <div class="under-hero" style="--hero-fade:linear-gradient(180deg, hsl(${hue} 40% 14% / .6), transparent)">
        <div class="actions">
          ${tr
            ? html`<button class="btn primary" id="rag-tr-toggle">${icon("lucide:languages")}${showZh ? "查看英文原文" : "切换中文译文"}</button>
                <button class="btn" id="rag-tr-run" ${translating ? "disabled" : ""}>${translating ? html`<span class="loader" style="width:14px;height:14px"></span> 翻译中…` : html`${icon("lucide:refresh-cw")}重新翻译`}</button>`
            : html`<button class="btn accent" id="rag-tr-run" ${translating ? "disabled" : ""}>${translating ? html`<span class="loader" style="width:14px;height:14px"></span> 正在调用 AI 翻译并缓存…` : html`${icon("lucide:languages")}一键翻译并缓存`}</button>`}
          ${x.url ? html`<button class="btn" data-u="${x.url}">${icon("lucide:external-link")}原始技术文献</button>` : ""}
          <button class="btn" id="rag-ask">${icon("lucide:sparkles")}问 AI 深入剖析</button>
          <a class="btn" href="#/learn?t=rag">${icon("lucide:chevron-left")}返回根因知识库</a>
          ${tr?.at ? html`<span class="faint mono" style="margin-left:auto;font-size:11.5px">本地译文缓存 · ${ago(tr.at)} · ${tr.provider || "AI"}</span>` : ""}
        </div>
        <div style="padding:8px 28px 32px">
          <div class="cols">
            <div>
              ${sections.map(([k, label, ic], idx) => html`<div class="box ${idx === 0 ? "tint" : ""}" style="${idx === 0 ? `--h:hsl(${hue} 60% 48%)` : ""}">
                <h3>${icon(ic)}${label}</h3>
                <div class="md">${raw(renderMdSafe(tf[k] || x[k]))}</div>
              </div>`)}
            </div>
            <div>
              <div class="box">
                <h3>${icon("lucide:fingerprint")}条目元数据</h3>
                <dl class="kv">
                  <dt>条目编号</dt><dd class="mono">${x.extraction_id}</dd>
                  ${x.cwe_id ? html`<dt>关联 CWE</dt><dd class="mono">${x.cwe_id}</dd>` : ""}
                  ${x.vuln_class ? html`<dt>漏洞分类</dt><dd>${classLabel(zh, x.vuln_class)}</dd>` : ""}
                  ${x.target_technology ? html`<dt>目标技术栈</dt><dd>${x.target_technology}</dd>` : ""}
                  ${x.affected_versions ? html`<dt>受影响版本</dt><dd class="mono">${x.affected_versions}</dd>` : ""}
                  ${x.source_name ? html`<dt>知识来源</dt><dd>${x.source_name}</dd>` : ""}
                  ${x.publisher ? html`<dt>发布机构</dt><dd>${x.publisher}</dd>` : ""}
                </dl>
              </div>
            </div>
          </div>
        </div>
      </div>`);

    wireMd(view);
    const tgl = $("#rag-tr-toggle", view);
    if (tgl) tgl.onclick = () => { showZh = !showZh; paint(); };
    const runBtn = $("#rag-tr-run", view);
    if (runBtn) {
      runBtn.onclick = async () => {
        if (translating) return;
        translating = true;
        paint();
        const payload = {};
        if (x.title) payload.title = x.title;
        for (const [k] of sections) payload[k] = String(x[k]).slice(0, 2400);
        try {
          tr = await invoke("translate_content", { key: cacheKey, kind: "CWE 漏洞根因提炼", fields: payload, force: Boolean(tr) });
          if (!isCurrent()) return;
          showZh = true;
          toast("已翻译为中文并永久缓存到本地库");
        } catch (err) {
          toast("翻译失败：" + String(err));
        } finally {
          translating = false;
          if (isCurrent()) paint();
        }
      };
    }
    $("#rag-ask", view).onclick = () => askAbout(`请结合根因知识库条目 ${x.cwe_id || ""}（${x.title || x.vuln_class || ""}），讲解此类漏洞在真实项目中的审计定位技巧与防御方案。`);
  };

  paint();
  wire(view);
}

// ------------------------------------------------------------------ 本地靶场工具对照手册整页 Hero
export async function learnHandbook({ view, isCurrent }) {
  view.className = "view flush";
  const ov = OV_CACHE || await devoxOverview();
  if (!isCurrent()) return;
  const md = ov?.tool_exercises_md || "";
  const hue = 198;
  view.innerHTML = String(html`
    <div class="hero">
      <div class="bg" style="background:${gradient(hue, 40, 10)}"></div>
      <div class="art icon" style="background:${gradient(hue, 54, 22)}">${icon("lucide:scroll-text")}</div>
      <div class="meta">
        <div class="eyebrow" style="color:rgba(255,255,255,.82)">实战武库 · 本地实验场配套手册</div>
        <div class="title">工具教学 × 本地靶场实战对照手册</div>
        <div class="line">将核心安全检测与审计工具直接映射到本机 NovaCorp 三层实验场</div>
      </div>
    </div>
    <div class="under-hero" style="--hero-fade:linear-gradient(180deg, hsl(${hue} 40% 14% / .6), transparent)">
      <div class="actions">
        <a class="btn accent" href="#/arena">${icon("lucide:swords")}打开演练控制台</a>
        <a class="btn" href="#/learn?t=tools">${icon("lucide:chevron-left")}返回安全工具</a>
      </div>
      <div style="padding:8px 28px 32px;max-width:1020px">
        ${md ? html`<div class="box md">${raw(renderMdSafe(md))}</div>` : devoxUnavailable("暂未检测到本地靶场对照手册")}
      </div>
    </div>`);
  wireMd(view);
  wire(view);
}

// ------------------------------------------------------------------ 原版训练平台与工具详情（保持纯正原版设计）
export async function learnPlatform({ view, params }) {
  const d = await learnData();
  const p = d.platforms.find((x) => x.id === params[0]);
  view.className = "view flush";
  if (!p) { view.innerHTML = String(html`<div class="empty">${icon("lucide:circle-help")}<b>未找到该平台</b></div>`); return; }
  const hue = hueFor(p.id);
  view.innerHTML = String(html`
    <div class="hero"><div class="bg" style="background:${gradient(hue, 42, 10)}"></div>
      <div class="art icon" style="background:${gradient(hue, 56, 24)}">${icon(p.icon || "lucide:graduation-cap")}</div>
      <div class="meta"><div class="eyebrow" style="color:rgba(255,255,255,.8)">${kindZh(p.kind)} · ${levelZh(p.level)}</div><div class="title">${p.name}</div>
        <div class="line">${p.pricing}</div>
        <div class="tags" style="margin-top:14px"><button class="btn accent" data-u="${p.url}">${icon("lucide:external-link")}前往 ${p.name}</button></div></div></div>
    <div class="under-hero" style="--hero-fade:linear-gradient(180deg, hsl(${hue} 40% 14% / .6), transparent)"><div style="padding:22px 28px 30px">
      <p class="lead">${p.summary}</p>
      ${p.best_for?.length ? html`<div class="tags" style="margin:14px 0 20px">${p.best_for.map((s) => html`<a class="tag" href="#/c/${s}">${catName(s)}</a>`)}</div>` : ""}
      <div class="cols"><div>
        <div class="group-h">${icon("lucide:rocket")}快速上手</div>
        <div class="steps">${(p.getting_started || []).map((s, i) => html`<div class="box" style="margin-bottom:10px"><h3><span class="mono faint">${String(i + 1).padStart(2, "0")}</span> ${s.title}</h3><p class="desc s">${s.detail}</p>${s.command ? cmd(s.command) : ""}</div>`)}</div>
        <div class="group-h">${icon("lucide:route")}解题与渗透流程</div>
        <div class="box"><ul class="bul">${(p.workflow || []).map((w) => html`<li>${w}</li>`)}</ul></div>
      </div><div>
        <div class="box"><h3>${icon("lucide:lightbulb")}实战建议与避坑指南</h3><ul class="bul">${(p.tips || []).map((w) => html`<li>${w}</li>`)}</ul></div>
        ${p.paths?.length ? html`<div class="box"><h3>${icon("lucide:map")}推荐学习路线</h3><div class="ref-list">${p.paths.map((x) => html`<a href="#" data-u="${x.url}">${icon("lucide:arrow-up-right", "s")}<span class="u" style="color:var(--text)">${x.name}</span><span class="tg">${(x.covers || []).slice(0, 3).map((c) => html`<span>${catName(c)}</span>`)}</span></a>`)}</div></div>` : ""}
      </div></div></div></div>`);
  wire(view);
}

export async function learnTool({ view, params }) {
  const d = await learnData();
  const t = d.tools.find((x) => x.id === params[0]);
  view.className = "view flush";
  if (!t) { view.innerHTML = String(html`<div class="empty">${icon("lucide:circle-help")}<b>未找到该工具</b></div>`); return; }
  const hue = hueFor(t.category + t.id);
  view.innerHTML = String(html`
    <div class="hero"><div class="bg" style="background:${gradient(hue, 38, 10)}"></div>
      <div class="art icon" style="background:${gradient(hue, 50, 22)}">${icon(t.icon || "lucide:wrench")}</div>
      <div class="meta"><div class="eyebrow" style="color:rgba(255,255,255,.8)">安全工具 · ${toolCatZh(t.category)}</div><div class="title">${t.name}</div>
        <div class="line">${t.summary}</div>
        <div class="tags" style="margin-top:14px"><button class="btn accent" data-u="${t.url}">${icon("lucide:external-link")}官方网站</button></div></div></div>
    <div class="under-hero" style="--hero-fade:linear-gradient(180deg, hsl(${hue} 40% 14% / .6), transparent)"><div style="padding:22px 28px 30px">
      <div class="cols"><div>
        <div class="group-h">${icon("lucide:download")}安装方式</div><div class="box md">${raw(renderMdSafe(t.install || ""))}</div>
        <div class="group-h">${icon("lucide:terminal")}核心常用命令</div>
        ${(t.basics || []).map((b) => html`<div class="box" style="margin-bottom:10px"><h3>${b.title}</h3>${cmd(b.command)}${b.note ? html`<p class="desc s" style="margin-top:8px">${b.note}</p>` : ""}</div>`)}
      </div><div>
        <div class="box"><h3>${icon("lucide:plug")}联动与自动化脚本</h3><div class="md">${raw(renderMdSafe(t.interfacing || ""))}</div></div>
        ${t.docs?.length ? html`<div class="box"><h3>${icon("lucide:book-open")}参考文档</h3><div class="ref-list">${t.docs.map((x) => html`<a href="#" data-u="${x.url}">${icon("lucide:arrow-up-right", "s")}<span class="u" style="color:var(--text)">${x.name}</span></a>`)}</div></div>` : ""}
      </div></div></div></div>`);
  wireMd(view);
  wire(view);
}

/** Practice block for a category page / vuln page. */
export async function practiceBox(slugs) {
  const d = await learnData();
  const plat = Object.fromEntries(d.platforms.map((p) => [p.id, p]));
  const items = [];
  for (const s of slugs) for (const it of d.practice_by_category[s] || []) if (!items.some((x) => x.url === it.url)) items.push(it);
  if (!items.length) return "";
  return String(html`<div class="box"><h3>${icon("lucide:flask-conical")}配套实战靶场<span class="right"><a href="#/learn?t=practice">实战武库 →</a></span></h3>
    <div class="ref-list">${items.slice(0, 10).map((it) => html`<a href="#" data-u="${it.url}">${icon(plat[it.platform]?.icon || "lucide:flask-conical", "s")}<span class="u" style="color:var(--text)">${it.name}</span><span class="tg"><span>${plat[it.platform]?.name || it.platform}</span></span></a>`)}</div></div>`);
}
