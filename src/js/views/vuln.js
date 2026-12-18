import { askAbout } from "../chat.js";

/** "前 0.01%" 百分位标签，避免四舍五入归零 */
const topPct = (p) => {
  const t = (1 - (p || 0)) * 100;
  return "前 " + (t >= 1 ? t.toFixed(0) : t >= 0.1 ? t.toFixed(1) : t > 0 ? t.toFixed(2) : "0.01") + "%";
};
import { practiceBox, devoxZh, localizedPack } from "./learn.js";
// The vulnerability page: everything known about one CVE / advisory.

import { html, raw, icon, invoke, go, $, $$, esc, fmtNum, fmtDate, ago, pct, host, copy, modal, toast, openUrl, cat, store } from "../core.js";
import { cover, gradient, hueOf, sevBadge, primaryCat, shelf, wireRows, wireCards, SEV_COLOR, SEV_LABEL } from "../ui.js";

const MSF_RANK = { 600: "极佳", 500: "优秀", 400: "良好", 300: "标准", 200: "一般", 100: "较低", 0: "手动" };
const SRC = {
  metasploit: ["Metasploit", "lucide:crosshair"],
  exploitdb: ["Exploit-DB", "lucide:bug"],
  nuclei: ["Nuclei", "lucide:radar"],
  github: ["GitHub", "si:github"],
  vulhub: ["Vulhub 靶场", "lucide:container"],
};
const PHASE_ZH = {
  recon: "信息收集", detect: "漏洞探测", exploit: "漏洞利用",
  post: "后渗透", analyze: "逆向分析", defend: "防御加固",
};
const TACTIC_ZH = {
  reconnaissance: "侦察", "resource-development": "资源开发", "initial-access": "初始访问",
  execution: "执行", persistence: "持久化", "privilege-escalation": "权限提升",
  "defense-evasion": "防御规避", "credential-access": "凭据访问", discovery: "发现",
  "lateral-movement": "横向移动", collection: "收集", "command-and-control": "命令与控制",
  exfiltration: "数据渗出", impact: "影响",
  "network-effects": "网络效应", "remote-service-effects": "远程服务效应",
  "inhibit-response-function": "抑制响应功能", "impair-process-control": "破坏流程控制",
  "evasion": "规避",
};
const SSVC_KEY_ZH = {
  Exploitation: "利用态势", Automatable: "可自动化", "Technical Impact": "技术影响",
};
const SSVC_VAL_ZH = {
  active: "活跃在野", poc: "已有 PoC", none: "暂无利用",
  yes: "是", no: "否", total: "完全控制", partial: "部分影响",
};
const TACTIC = (t) => TACTIC_ZH[t] || t.replace(/-/g, " ").replace(/\b\w/g, (m) => m.toUpperCase());

export async function viewMarkdown(url, title, original) {
  const m = modal(title, html`<div class="md" style="padding:20px 24px"><span class="loader"></span></div>`);
  try {
    const text = await invoke("source_code", { url });
    const box = $(".md", m.el);
    box.innerHTML = window.DOMPurify.sanitize(window.marked.parse(text));
    const base = url.replace(/[^/]*$/, "");
    for (const img of $$("img", box)) { const src = img.getAttribute("src"); if (src && !/^https?:/.test(src)) img.src = base + src; img.style.maxWidth = "100%"; img.style.borderRadius = "8px"; }
    for (const pre of $$("pre code", box)) window.hljs?.highlightElement(pre);
    for (const a of $$("a", box)) { const u = a.getAttribute("href"); a.onclick = (ev) => { ev.preventDefault(); if (u) openUrl(/^https?:/.test(u) ? u : (original || url)); }; }
  } catch (e) {
    $(".md", m.el).textContent = "加载失败：" + e;
  }
}

// ---------------------------------------------------------------- CVSS
const CVSS3 = {
  AV: ["攻击途径", { N: ["网络", 2], A: ["相邻网络", 1], L: ["本地", 0], P: ["物理接触", 0] }],
  AC: ["攻击复杂度", { L: ["低", 2], H: ["高", 0] }],
  AT: ["攻击前置条件", { N: ["无", 2], P: ["需满足", 0] }],
  PR: ["所需权限", { N: ["无", 2], L: ["低权限", 1], H: ["高权限", 0] }],
  Au: ["身份认证", { N: ["无需认证", 2], S: ["单次认证", 1], M: ["多次认证", 0] }],
  UI: ["用户交互", { N: ["无", 2], R: ["需要交互", 0], P: ["被动交互", 1], A: ["主动交互", 0] }],
  S: ["影响范围", { U: ["未改变", 0], C: ["已突破", 2] }],
  C: ["机密性", { H: ["高", 2], L: ["低", 1], N: ["无", 0], C: ["完全", 2], P: ["部分", 1] }],
  I: ["完整性", { H: ["高", 2], L: ["低", 1], N: ["无", 0], C: ["完全", 2], P: ["部分", 1] }],
  A: ["可用性", { H: ["高", 2], L: ["低", 1], N: ["无", 0], C: ["完全", 2], P: ["部分", 1] }],
  VC: ["机密性（受漏洞系统）", { H: ["高", 2], L: ["低", 1], N: ["无", 0] }],
  VI: ["完整性（受漏洞系统）", { H: ["高", 2], L: ["低", 1], N: ["无", 0] }],
  VA: ["可用性（受漏洞系统）", { H: ["高", 2], L: ["低", 1], N: ["无", 0] }],
  SC: ["机密性（后续系统）", { H: ["高", 2], L: ["低", 1], N: ["无", 0] }],
  SI: ["完整性（后续系统）", { H: ["高", 2], L: ["低", 1], N: ["无", 0] }],
  SA: ["可用性（后续系统）", { H: ["高", 2], L: ["低", 1], N: ["无", 0] }],
};
function vectorParts(v) {
  if (!v) return [];
  return v.split("/").map((p) => p.split(":")).filter(([k]) => CVSS3[k]).map(([k, val]) => {
    const [label, map] = CVSS3[k];
    const [text, lvl] = map[val] || [val, 1];
    return { label, text, cls: lvl === 2 ? "bad" : lvl === 1 ? "mid" : "ok" };
  });
}
function gauge(score, color) {
  const r = 32, c = 2 * Math.PI * r, f = Math.max(0, Math.min(1, (score ?? 0) / 10));
  return html`<div class="gauge"><svg viewBox="0 0 76 76"><circle cx="38" cy="38" r="${r}" fill="none" stroke="rgba(255,255,255,.08)" stroke-width="7"/>
    <circle cx="38" cy="38" r="${r}" fill="none" stroke="${color}" stroke-width="7" stroke-linecap="round" stroke-dasharray="${c * f} ${c}"/></svg>
    <b>${score != null ? Number(score).toFixed(1) : "—"}</b></div>`;
}
function spark(series) {
  if (!series?.length) return "";
  const W = 320, H = 70, max = Math.max(0.0001, ...series.map((p) => p.epss || 0));
  const pts = series.map((p, i) => [(i / Math.max(1, series.length - 1)) * W, H - 4 - ((p.epss || 0) / max) * (H - 10)]);
  const d = pts.map((p, i) => (i ? "L" : "M") + p[0].toFixed(1) + " " + p[1].toFixed(1)).join(" ");
  return raw(`<svg class="spark" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">
    <defs><linearGradient id="sg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="var(--accent)" stop-opacity=".35"/><stop offset="1" stop-color="var(--accent)" stop-opacity="0"/></linearGradient></defs>
    <path d="${d} L ${W} ${H} L 0 ${H} Z" fill="url(#sg)"/><path d="${d}" fill="none" stroke="var(--accent)" stroke-width="2" vector-effect="non-scaling-stroke"/></svg>`);
}

const cmd = (c) => html`<div class="cmd">${c}<button class="cp" data-copy="${c}" title="复制命令">${icon("lucide:copy")}</button></div>`;

function langOf(url) {
  const ext = (url.split("?")[0].split(".").pop() || "").toLowerCase();
  return { rb: "ruby", py: "python", c: "c", h: "c", cpp: "cpp", cc: "cpp", txt: "plaintext", sh: "bash", pl: "perl", php: "php",
    js: "javascript", ts: "typescript", yaml: "yaml", yml: "yaml", go: "go", java: "java", html: "xml", xml: "xml", ps1: "powershell",
    rs: "rust", cs: "csharp", md: "markdown", json: "json", asm: "x86asm", s: "x86asm", lua: "lua", jsp: "java", asp: "vbscript", sql: "sql" }[ext] || "";
}

export async function viewCode(url, title, original) {
  const m = modal(title, html`<pre class="code"><code><span class="loader"></span> 正在拉取源码…</code></pre>`);
  const head = $(".mh", m.el);
  head.insertAdjacentHTML("beforeend", String(html`<button class="btn sm" data-cp>${icon("lucide:copy")}复制</button><button class="btn sm" data-open>${icon("lucide:external-link")}打开原页</button>`));
  try {
    const text = await invoke("source_code", { url });
    const code = $("code", m.el);
    code.textContent = text;
    const lang = langOf(url);
    if (window.hljs) {
      try {
        const r = lang && hljs.getLanguage(lang) ? hljs.highlight(text, { language: lang }) : hljs.highlightAuto(text.slice(0, 200000));
        code.innerHTML = r.value;
      } catch {}
    }
    $("[data-cp]", m.el).onclick = () => copy(text, "源码已复制");
  } catch (e) {
    $("code", m.el).textContent = "源码拉取失败：" + e;
  }
  $("[data-open]", m.el).onclick = () => openUrl(original || url);
}

// ---------------------------------------------------------------- page
export async function vuln({ view, params, isCurrent }) {
  const id = params[0];
  view.className = "view flush";
  view.innerHTML = String(html`<div class="hero"><div class="bg skeleton" style="border-radius:0"></div></div>`);
  let d;
  try { d = await invoke("vuln", { id }); }
  catch (e) {
    view.innerHTML = String(html`<div class="empty" style="padding-top:120px">${icon("lucide:search-x")}<b>本地库暂未收录 ${id}</b>
      该编号可能是上次同步后新披露的漏洞，或已被 NVD 驳回。<div style="margin-top:16px;display:flex;gap:8px;justify-content:center">
      <button class="btn" data-u="https://nvd.nist.gov/vuln/detail/${id}">在 NVD 中查看</button><button class="btn" data-u="https://www.cve.org/CVERecord?id=${id}">在 cve.org 中查看</button></div></div>`);
    $$("[data-u]", view).forEach((b) => (b.onclick = () => openUrl(b.dataset.u)));
    return;
  }
  if (!isCurrent()) return;
  const v = d.vuln, c = v.card;
  const k = primaryCat(c);
  const hue = hueOf(c);
  const ex = d.exploits;
  const counts = {
    metasploit: ex.filter((e) => e.source === "metasploit").length,
    exploitdb: ex.filter((e) => e.source === "exploitdb").length,
    nuclei: ex.filter((e) => e.source === "nuclei").length,
    github: ex.filter((e) => e.source === "github").length,
    vulhub: ex.filter((e) => e.source === "vulhub").length,
  };
  const initTr = d.cached_tr?.fields ? d.cached_tr : null;
  const state = {
    tab: "overview",
    enrich: d.cached_enrich || null,
    d,
    tr: initTr,
    showZh: Boolean(initTr),
    translating: false,
    devoxZh: null,
  };
  const refs = Array.isArray(v.refs) ? v.refs : [];
  const tabs = [
    ["overview", "概览", "lucide:layout-dashboard"],
    ["exploits", "漏洞利用", "lucide:swords", ex.length],
    ["patch", "补丁与修复", "lucide:shield-check"],
    ["tools", "实战工具", "lucide:wrench", d.tools.length],
    ["explain", "原理解析", "lucide:graduation-cap", d.attack.length || null],
    ["affected", "受影响范围", "lucide:package", d.packages.length || null],
    ["refs", "参考链接", "lucide:link", refs.length],
    ["timeline", "时间线", "lucide:calendar-clock"],
    ["notes", "个人笔记", "lucide:notebook-pen"],
    ["ai", "AI 深度剖析", "lucide:sparkles"],
  ];

  view.innerHTML = String(html`
    <div class="hero">
      <div class="bg" style="background:${gradient(hue, 40, 9)}"></div>
      <div class="art">${cover(c, { big: true })}</div>
      <div class="meta">
        <div>${c.kev ? html`<span class="live">已在野利用${c.ransomware ? " · 涉勒索攻击" : ""}</span>` : html`<span class="eyebrow" style="color:rgba(255,255,255,.8)">${k ? k.name : "漏洞情报"}${v.source === "osv" ? " · 安全公告" : ""}</span>`}<span class="eyebrow" id="v-tr-flag" style="margin-left:10px;color:rgba(255,255,255,.72)"></span></div>
        <div class="title sel" id="v-hero-title">${c.title || c.id}</div>
        <div class="line">
          <b class="mono sel">${c.id}</b>
          ${c.vendor || c.product ? html`<span class="dotsep"></span><span>${[c.vendor, c.product].filter(Boolean).join(" · ")}</span>` : ""}
          ${c.published ? html`<span class="dotsep"></span><span>披露于 ${fmtDate(c.published)}</span>` : ""}
          ${v.aliases.length ? html`<span class="dotsep"></span><span class="mono" style="font-size:12px">${v.aliases.slice(0, 3).join(" · ")}</span>` : ""}
        </div>
        <div class="line" style="margin-top:2px">${sevBadge(c.severity, c.cvss)}
          ${c.epss != null ? html`<span class="tag" style="background:rgba(0,0,0,.35)">EPSS ${pct(c.epss, 2)} · ${topPct(c.epss_pct)}</span>` : ""}
          ${d.categories.slice(0, 5).map((x) => html`<span class="tag" data-cat="${x.slug}" style="background:rgba(0,0,0,.35)">${icon(x.icon)}${x.name}</span>`)}
        </div>
      </div>
    </div>
    <div class="under-hero" style="--hero-fade:linear-gradient(180deg, hsl(${hue} 40% 14% / .6), transparent)">
      <div class="actions">
        <button class="play" id="v-play" title="直接查看首选利用代码">${icon("lucide:play")}</button>
        <button class="ibtn ${d.saved ? "on" : ""}" id="v-save" title="加入或移出收藏">${icon(d.saved ? "lucide:bookmark-check" : "lucide:bookmark")}</button>
        <button class="ibtn" id="v-copy" title="复制漏洞编号">${icon("lucide:copy")}</button>
        <button class="btn accent" id="v-ask" title="向 AI 助手深入提问该漏洞">${icon("lucide:sparkles")}问 AI 助手</button>
        <button class="btn" id="v-tr-btn" title="一键将英文漏洞标题、描述与处置要求翻译为中文并永久缓存到本地">${icon("lucide:languages")}<span>一键翻译</span></button>
        <button class="ibtn" id="v-tr-redo" title="重新翻译并刷新本地译文缓存" style="display:none">${icon("lucide:refresh-cw")}</button>
        ${counts.vulhub ? html`<button class="btn" id="v-arena" title="在演练控制台查看本地环境">${icon("lucide:swords")}打开演练控制台</button>` : ""}
        <button class="btn" data-u="${c.id.startsWith("CVE-") ? `https://nvd.nist.gov/vuln/detail/${c.id}` : `https://osv.dev/vulnerability/${c.id}`}">${icon("lucide:external-link")}${c.id.startsWith("CVE-") ? "NVD" : "OSV"}</button>
        ${c.id.startsWith("CVE-") ? html`<button class="btn" data-u="https://www.cve.org/CVERecord?id=${c.id}">${icon("lucide:external-link")}cve.org</button>` : ""}
        <span class="grow" style="flex:1"></span>
        <span class="faint mono" style="font-size:12px" id="v-enrich-state"><span class="loader" style="width:12px;height:12px"></span> 实时情报源</span>
      </div>
      <div class="tabs" id="v-tabs">${tabs.map(([key, l, i, n]) => html`<button data-tab="${key}" class="${key === "overview" ? "on" : ""}">${icon(i)}${l}${n ? html`<span class="n">${n}</span>` : ""}</button>`)}</div>
      <div class="tabpane" id="v-pane"></div>
    </div>`);

  const syncTrChrome = () => {
    const tf = state.showZh && state.tr?.fields ? state.tr.fields : null;
    const hTitle = $("#v-hero-title", view);
    if (hTitle) hTitle.textContent = tf?.title || c.title || c.id;
    const flag = $("#v-tr-flag", view);
    if (flag) flag.textContent = tf ? "· 中文译文（已缓存）" : "";
    const btn = $("#v-tr-btn", view);
    const redo = $("#v-tr-redo", view);
    if (btn) {
      btn.disabled = state.translating;
      btn.className = state.tr ? (state.showZh ? "btn primary" : "btn accent") : "btn";
      btn.innerHTML = state.translating
        ? '<span class="loader" style="width:14px;height:14px"></span> 翻译中…'
        : String(html`${icon("lucide:languages")}<span>${state.tr ? (state.showZh ? "查看原文" : "中文译文") : "一键翻译"}</span>`);
    }
    if (redo) redo.style.display = state.tr && !state.translating ? "grid" : "none";
  };

  const runTranslate = async (force = false) => {
    if (state.translating) return;
    state.translating = true;
    syncTrChrome();
    const fields = {
      title: c.title || "",
      description: v.description || "",
    };
    if (state.enrich?.cve?.title && state.enrich.cve.title !== c.title) fields.cna_title = state.enrich.cve.title;
    if (v.kev_action) fields.kev_action = v.kev_action;
    if (d.cwes?.[0]?.name) fields.cwe0_name = d.cwes[0].name;
    if (d.cwes?.[0]?.description) fields.cwe0_desc = String(d.cwes[0].description).slice(0, 1200);
    try {
      const res = await invoke("translate_content", {
        key: `cve:${c.id}`,
        kind: "CVE 漏洞详情",
        fields,
        force,
      });
      if (!document.body.contains(view)) return;
      state.tr = res;
      state.showZh = true;
      toast("已翻译为中文并永久缓存到本地库");
    } catch (err) {
      toast("翻译失败：" + String(err));
    } finally {
      state.translating = false;
      if (document.body.contains(view)) {
        syncTrChrome();
        const y = $("#scroller").scrollTop;
        show(state.tab);
        $("#scroller").scrollTop = y;
      }
    }
  };

  $("#v-tr-btn", view).onclick = () => {
    if (state.tr) {
      state.showZh = !state.showZh;
      syncTrChrome();
      const y = $("#scroller").scrollTop;
      show(state.tab);
      $("#scroller").scrollTop = y;
    } else {
      runTranslate(false);
    }
  };
  $("#v-tr-redo", view).onclick = () => runTranslate(true);

  const pane = $("#v-pane", view);
  wireCards(pane);
  const show = (t, { animate = true } = {}) => {
    state.tab = t;
    $$("#v-tabs button", view).forEach((b) => b.classList.toggle("on", b.dataset.tab === t));
    pane.innerHTML = String(TABS[t](state));
    if (t === "tools") practiceBox(state.d.categories?.map?.((c) => c.slug || c) || state.d.vuln.card.cats || []).then((h) => { const el = $("#v-practice", pane); if (el) el.innerHTML = h; });
    if (animate) {
      pane.classList.remove("fade-in");
      void pane.offsetWidth;
      pane.classList.add("fade-in");
    }
    after(pane, state);
  };
  state.show = show;
  $("#v-tabs", view).onclick = (e) => {
    const b = e.target.closest("[data-tab]");
    if (b) { show(b.dataset.tab); const top = $("#v-tabs", view).offsetTop - 60; const sc = $("#scroller"); if (sc.scrollTop > top) sc.scrollTop = top; }
  };
  view.addEventListener("click", (e) => {
    const u = e.target.closest("[data-u]"); if (u) { e.preventDefault(); return openUrl(u.dataset.u); }
    const cp = e.target.closest("[data-copy]"); if (cp) return copy(cp.dataset.copy);
    const ct = e.target.closest("[data-cat]"); if (ct) return go("/c/" + ct.dataset.cat);
    const code = e.target.closest("[data-code]"); if (code) return viewCode(code.dataset.code, code.dataset.title || "源码", code.dataset.orig);
    const mdl = e.target.closest("[data-md]"); if (mdl) return viewMarkdown(mdl.dataset.md, mdl.dataset.title || "复现指南", mdl.dataset.orig);
    const shot = e.target.closest("[data-shot]"); if (shot) return modal("截图预览", html`<img src="${shot.dataset.shot}" alt="">`);
    const goto = e.target.closest("[data-goto]"); if (goto) return show(goto.dataset.goto);
    const vid = e.target.closest("[data-vid]"); if (vid) return go("/v/" + vid.dataset.vid);
    const vhw = e.target.closest("[data-vh-wake]"); if (vhw) return go("/arena?target=" + encodeURIComponent(vhw.dataset.vhWake) + "&autowake=1");
  });
  $("#v-ask", view).onclick = () => askAbout(`像写一篇高质量 CTF Write-up 一样剖析 ${c.id}：说明漏洞根因、结合本地库收录的工具梳理靶场复现利用步骤，以及检测与修复方案。`);
  const arenaBtn = $("#v-arena", view);
  if (arenaBtn) arenaBtn.onclick = () => go("/arena?target=" + encodeURIComponent(c.id));
  $("#v-save", view).onclick = async (e) => {
    const on = await invoke("toggle_saved", { id: c.id });
    const b = e.currentTarget; b.classList.toggle("on", on);
    b.innerHTML = String(icon(on ? "lucide:bookmark-check" : "lucide:bookmark"));
    toast(on ? "已加入收藏" : "已移出收藏");
    document.dispatchEvent(new CustomEvent("library-changed"));
  };
  $("#v-copy", view).onclick = () => copy(c.id, `已复制 ${c.id}`);
  $("#v-play", view).onclick = () => {
    const best = ex.find((e) => e.source === "metasploit") || ex.find((e) => e.source === "exploitdb") || ex.find((e) => e.source === "nuclei");
    if (best) return viewCode(best.raw_url, `${SRC[best.source][0]} — ${best.title}`, best.url);
    const gh = ex.find((e) => e.source === "github");
    if (gh) return openUrl(gh.url);
    show("exploits");
  };
  syncTrChrome();
  show("overview", { animate: false });

  // devox knowledge base association (with offline Chinese pack titles)
  Promise.all([
    invoke("devox_for_cve", { cveId: c.id }).catch(() => null),
    devoxZh().catch(() => null),
  ]).then(([dx, dz]) => {
    if (!document.body.contains(pane) || !dx) return;
    state.devox = dx;
    state.devoxZh = dz;
    const box = $("#v-devox-box", pane);
    if (box && state.tab === "overview") box.innerHTML = String(renderDevoxBox(dx, dz));
  }).catch(() => {});

  // live enrichment (only re-paints tab pane if new remote data actually arrived)
  invoke("enrich", { id: c.id, force: false }).then((en) => {
    if (!document.body.contains(pane)) return;
    const hadNone = !state.enrich;
    state.enrich = en;
    const st = $("#v-enrich-state", view);
    if (st) st.innerHTML = en.errors?.length ? String(html`<span title="${en.errors.join("\n")}">${icon("lucide:cloud-off", "s")} 部分实时数据可用</span>`) : String(html`${icon("lucide:cloud-check", "s")} 实时情报已同步`);
    if ((en.updated || hadNone) && ["overview", "exploits", "patch", "affected", "timeline", "refs"].includes(state.tab)) {
      if (pane.contains(document.activeElement) && /INPUT|TEXTAREA/.test(document.activeElement.tagName)) return;
      const y = $("#scroller").scrollTop;
      show(state.tab, { animate: false });
      $("#scroller").scrollTop = y;
    }
  }).catch(() => {});
}

// ---------------------------------------------------------------- tab bodies
function avail(label, ic, n) {
  return html`<div class="${n ? "yes" : "no"}">${icon(n ? ic : "lucide:minus")}${label}<b>${n || "—"}</b></div>`;
}

const TABS = {
  overview(s) {
    const { d, enrich: en } = s;
    const v = d.vuln, c = v.card;
    const parts = vectorParts(v.cvss_vector);
    const ex = d.exploits;
    const n = (src) => ex.filter((e) => e.source === src).length;
    const gh = en?.github?.total ?? null;
    const ssvc = en?.cve?.ssvc;
    const tf = s.showZh && s.tr?.fields ? s.tr.fields : {};
    const cnaTitle = tf.cna_title || en?.cve?.title;
    const descText = tf.description || v.description;
    const kevActionText = tf.kev_action || v.kev_action;
    return html`<div class="cols">
      <div>
        <div class="box">
          <h3>${icon("lucide:file-text")}漏洞描述<span class="right">${tf.description ? "中文译文 · 本地缓存" : (v.source === "osv" ? "GitHub / OSV 安全公告" : "NVD")}</span></h3>
          ${cnaTitle && cnaTitle !== (tf.title || c.title) ? html`<div class="h-s sel" style="margin-bottom:8px">${cnaTitle}</div>` : ""}
          <div class="desc">${descText || "暂无公开描述。"}</div>
        </div>
        <div class="box">
          <h3>${icon("lucide:swords")}利用态势一览<a class="right" href="javascript:void 0" data-goto="exploits" style="color:var(--text-2)">查看利用详情 →</a></h3>
          <div class="avail">
            ${avail("已在野利用（CISA KEV）", "lucide:flame", c.kev ? "是" : 0)}
            ${avail("Metasploit 模块", "lucide:crosshair", n("metasploit"))}
            ${avail("Exploit-DB 利用", "lucide:bug", n("exploitdb"))}
            ${avail("Nuclei 检测模板", "lucide:radar", n("nuclei"))}
            ${avail("PoC 仓库（本地索引）", "si:github", n("github"))}
            ${avail("GitHub 仓库（实时检索）", "lucide:search-code", gh)}
            ${avail("实战靶场（Vulhub）", "lucide:container", n("vulhub"))}
            ${avail("ATT&CK 攻击技术", "lucide:target", d.attack.length)}
          </div>
          ${ssvc ? html`<div class="vector" style="margin-top:12px">
            ${Object.entries(ssvc).filter(([k2]) => k2 !== "timestamp").map(([k2, val]) => html`<div class="${/active|yes|total/i.test(val) ? "bad" : /poc|partial/i.test(val) ? "mid" : "ok"}"><span>CISA SSVC · ${SSVC_KEY_ZH[k2] || k2}</span><b>${SSVC_VAL_ZH[String(val).toLowerCase()] || String(val)}</b></div>`)}
          </div>` : ""}
        </div>
        ${en?.epss?.series?.length > 1 ? html`<div class="box">
          <h3>${icon("lucide:activity")}近 30 天利用概率走势<span class="right">FIRST EPSS</span></h3>
          ${spark(en.epss.series)}
          <div class="muted" style="font-size:12px;display:flex;justify-content:space-between;margin-top:6px"><span>${fmtDate(en.epss.series[0].date)}</span><span>当前 ${pct(en.epss.epss, 2)} · 百分位 ${pct(en.epss.pct, 1)}</span></div>
        </div>` : ""}
        ${en?.virustotal ? html`<div class="box"><h3>${icon("lucide:biohazard")}VirusTotal — 关联 ${c.id} 的样本文件<span class="right">${en.virustotal.total ?? ""}</span></h3>
          ${en.virustotal.error ? html`<p class="desc s">${en.virustotal.error}</p>` : html`<table class="data-table"><thead><tr><th>文件名</th><th>类型</th><th>检出数</th><th>威胁标签</th></tr></thead><tbody>
          ${(en.virustotal.items || []).map((f) => html`<tr><td><a href="#" data-u="https://www.virustotal.com/gui/file/${f.sha256}" class="mono" style="font-size:12px;text-decoration:underline">${f.name || String(f.sha256).slice(0, 16) + "…"}</a></td><td>${f.type}</td><td style="color:var(--red)">${f.malicious ?? 0}</td><td>${f.label || "—"}</td></tr>`)}</tbody></table>`}</div>` : ""}
        ${en?.cvedetails && typeof en.cvedetails === "object" ? html`<div class="box"><h3>${icon("lucide:database")}CVE Details<span class="right">cvedetails.com</span></h3>
          <dl class="kv">${Object.entries(en.cvedetails).filter(([, val]) => val !== null && typeof val !== "object" && String(val).length < 200).slice(0, 24).map(([k2, val]) => html`<dt>${k2}</dt><dd>${String(val)}</dd>`)}</dl></div>` : ""}
        ${d.cpe_products?.length ? html`<div class="box"><h3>${icon("lucide:boxes")}受影响产品<span class="right">按版本追踪</span></h3>
          <div class="tags">${d.cpe_products.map((p) => html`<a class="tag" href="#/p/${encodeURIComponent(p.vendor)}/${encodeURIComponent(p.product)}">${p.product.replace(/_/g, " ")}<span class="faint">${p.vendor}</span></a>`)}</div>
          <p class="faint" style="font-size:12px;margin-top:8px">点击任意产品，可查看具体受影响版本及该版本命中的其他漏洞。</p></div>` : ""}
        <div class="box">
          <h3>${icon("lucide:tags")}所属分类</h3>
          <div class="tags">${d.categories.map((x) => html`<span class="tag" data-cat="${x.slug}">${icon(x.icon)}${x.name}</span>`)}</div>
          ${v.cwes.length ? html`<div class="tags" style="margin-top:10px">${v.cwes.map((w) => {
            const row = d.cwes.find((r) => "CWE-" + r.id === w);
            return html`<span class="tag" data-goto="explain">${icon("lucide:microscope")}<span class="mono">${w}</span>${row ? html`<span class="muted">${row.name.length > 60 ? row.name.slice(0, 58) + "…" : row.name}</span>` : ""}</span>`;
          })}</div>` : ""}
        </div>
        <div id="v-devox-box">${s.devox ? renderDevoxBox(s.devox, s.devoxZh) : ""}</div>
      </div>
      <div>
        ${c.kev ? html`<div class="box kev-box">
          <h3>${icon("lucide:flame")}已知在野利用（CISA KEV）</h3>
          <dl class="kv"><dt>收录日期</dt><dd>${fmtDate(c.kev_added)} · ${ago(c.kev_added)}</dd>
          <dt>联邦修复期限</dt><dd>${fmtDate(v.kev_due)}</dd>
          <dt>涉勒索软件</dt><dd>${c.ransomware ? html`<b style="color:var(--red)">已确认</b>` : "未知"}</dd>
          <dt>强制处置要求</dt><dd>${kevActionText}</dd></dl>
        </div>` : ""}
        <div class="box">
          <h3>${icon("lucide:gauge")}严重程度<span class="right">CVSS ${v.cvss_version || ""}</span></h3>
          <div class="metric">${gauge(c.cvss, SEV_COLOR[c.severity] || "var(--text-3)")}
            <div><div class="lbl">基础评分</div><div class="val">${SEV_LABEL[c.severity] || "尚未评分"}</div><div class="sub mono" style="font-size:11px;word-break:break-all">${v.cvss_vector}</div></div></div>
          ${parts.length ? html`<div class="vector">${parts.map((p) => html`<div class="${p.cls}"><span>${p.label}</span><b>${p.text}</b></div>`)}</div>` : ""}
        </div>
        <div class="box">
          <h3>${icon("lucide:trending-up")}利用概率预测<span class="right">EPSS</span></h3>
          <div class="metric">${gauge(c.epss != null ? c.epss * 10 : null, "var(--accent)")}
            <div><div class="lbl">未来 30 天内被在野利用的概率</div><div class="val">${pct(c.epss, 2)}</div>
            <div class="sub">${c.epss_pct != null ? `高于全库 ${pct(c.epss_pct, 1)} 的 CVE` : "暂无 EPSS 评分"}</div></div></div>
        </div>
        <div class="box">
          <h3>${icon("lucide:fingerprint")}标识与元数据</h3>
          <dl class="kv"><dt>漏洞编号</dt><dd class="mono">${c.id}</dd>
            ${v.aliases.length ? html`<dt>关联别名</dt><dd class="mono" style="font-size:12px">${v.aliases.join(", ")}</dd>` : ""}
            <dt>记录状态</dt><dd>${v.status || "—"}</dd>
            ${en?.cve?.assigner ? html`<dt>编号分配机构</dt><dd>${en.cve.assigner}</dd>` : ""}
            <dt>最近更新</dt><dd>${fmtDate(v.modified)}</dd>
            ${en?.cve?.credits?.length ? html`<dt>致谢研究者</dt><dd>${en.cve.credits.slice(0, 6).join(", ")}</dd>` : ""}
          </dl>
        </div>
      </div>
    </div>
    <div style="margin-top:26px">
      ${d.related.length >= 3 ? shelf({ key: "rel", title: `${c.product || c.vendor} 更多漏洞`, subtitle: "同一产品，按热度排序", items: d.related }) : ""}
      ${d.similar.length >= 3 ? shelf({ key: "sim", title: "同类弱点 · 已武器化", subtitle: `同属 ${v.cwes[0]} 且已有在野利用或公开 EXP 的漏洞`, items: d.similar }) : ""}
    </div>`;
  },

  exploits(s) {
    const { d, enrich: en } = s;
    const v = d.vuln, c = v.card;
    const ex = d.exploits;
    const msf = ex.filter((e) => e.source === "metasploit");
    const edb = ex.filter((e) => e.source === "exploitdb");
    const nuc = ex.filter((e) => e.source === "nuclei");
    const ghIdx = ex.filter((e) => e.source === "github");
    const labs = ex.filter((e) => e.source === "vulhub");
    const ghLive = en?.github?.items || [];
    const ghNames = new Set(ghLive.map((r) => String(r.name).toLowerCase()));
    const ghExtra = ghIdx.filter((g) => !ghNames.has(g.reference.toLowerCase()));
    const none = !ex.length && !ghLive.length;
    return html`
      <div class="box" style="margin-bottom:18px;border-color:color-mix(in srgb,var(--yellow) 30%,transparent)">
        <div class="muted" style="font-size:12.5px;display:flex;gap:10px;align-items:center">${icon("lucide:scale", "s")}仅供合法授权测试、CTF 演练与安全研究使用。第三方利用代码均按原始公开内容呈现，运行前请务必审阅源码，严禁针对未经授权的目标系统执行。</div>
      </div>
      ${none ? html`<div class="empty">${icon("lucide:shield-question")}<b>暂未发现公开利用代码</b>
        Metasploit、Exploit-DB、Nuclei 与 PoC 仓库均未索引到关联 ${c.id} 的公开利用。
        ${c.kev ? " 但该漏洞已列入 CISA KEV 确认在野活跃利用——意味着存在非公开利用工具。" : ""}
        <div style="margin-top:14px"><button class="btn" data-goto="tools">${icon("lucide:wrench")}查看自测工具建议</button></div></div>` : ""}

      ${labs.length ? html`<div class="group-h">${icon("lucide:container")}实战靶场 — 本地一键拉起<span class="n">${labs.length}</span></div>
        <div class="xl">${labs.map((e) => html`<div class="x" style="grid-template-columns:42px minmax(0,1fr)">
          <div class="src">${icon("lucide:container")}</div>
          <div class="bd"><b>${e.title}</b><div class="m"><span>${icon("lucide:box")}Vulhub · docker compose</span><span class="mono">${e.reference}</span></div>
            <p style="-webkit-line-clamp:3">开箱即用的漏洞复现容器环境，附带完整复现步骤。在本地起环境、实战复现，演练完毕后一键销毁。</p>
            ${cmd("git clone --depth 1 https://github.com/vulhub/vulhub.git")}${cmd(`cd vulhub/${e.reference} && docker compose up -d`)}${cmd("docker compose down -v   # 演练结束后清理环境")}
            <div class="tags" style="margin-top:10px">
              <button class="btn sm primary" data-vh-wake="${c.id}">${icon("lucide:swords")}在演练控制台一键拉起靶机</button>
              ${e.raw_url ? html`<button class="btn sm accent" data-md="${e.raw_url}" data-title="${e.title}" data-orig="${e.url}">${icon("lucide:book-open")}阅读靶场复现文档</button>` : ""}
              <button class="btn sm" data-u="${e.url}">${icon("si:github")}在 GitHub 查看</button></div></div></div>`)}</div>` : ""}

      ${msf.length ? html`<div class="group-h">${icon("lucide:crosshair")}Metasploit 利用模块<span class="n">${msf.length}</span></div>
        <div class="xl">${msf.map((e) => html`<div class="x" style="grid-template-columns:42px minmax(0,1fr)">
          <div class="src">${icon("lucide:crosshair")}</div>
          <div class="bd"><b>${e.title}</b>
            <div class="m"><span class="mono">${e.reference}</span><span>${icon("lucide:award")}评级：${MSF_RANK[e.rank] ?? e.rank}</span>
              ${e.extra?.check ? html`<span>${icon("lucide:check-check")}支持无害检测 (check)</span>` : ""}
              ${e.extra?.rport ? html`<span>${icon("lucide:plug")}端口 ${e.extra.rport}</span>` : ""}
              ${e.platform ? html`<span>${icon("lucide:monitor")}${e.platform}</span>` : ""}
              ${e.date ? html`<span>${icon("lucide:calendar")}${fmtDate(e.date)}</span>` : ""}
              ${e.extra?.post_auth ? html`<span>${icon("lucide:key-round")}需身份认证</span>` : ""}</div>
            ${e.detail ? html`<p style="-webkit-line-clamp:4">${e.detail}</p>` : ""}
            ${Array.isArray(e.extra?.targets) && e.extra.targets.length ? html`<div class="tags" style="margin-top:8px">${e.extra.targets.slice(0, 8).map((t) => html`<span class="tag" style="cursor:default">${t}</span>`)}</div>` : ""}
            ${cmd(`msfconsole -q -x "use ${e.reference}; set RHOSTS <target>;${e.extra?.check ? " check;" : ""} show options"`)}
            <div class="tags" style="margin-top:10px"><button class="btn sm" data-code="${e.raw_url}" data-title="${e.reference}" data-orig="${e.url}">${icon("lucide:code")}查看模块源码</button>
              <button class="btn sm" data-u="${e.url}">${icon("si:github")}GitHub</button>
              <button class="btn sm" data-u="https://www.rapid7.com/db/modules/${e.reference}/">${icon("lucide:book-open")}Rapid7 文档</button></div>
          </div></div>`)}</div>` : ""}

      ${edb.length ? html`<div class="group-h">${icon("lucide:bug")}Exploit-DB 利用档案<span class="n">${edb.length}</span></div>
        <div class="xl">${edb.map((e) => html`<div class="x">
          <div class="src">${icon("lucide:bug")}</div>
          <div class="bd"><b>${e.title}</b>
            <div class="m"><span class="mono">EDB-${e.reference}</span>
              ${e.verified ? html`<span style="color:var(--green)">${icon("lucide:badge-check")}官方已验证</span>` : html`<span>${icon("lucide:badge-help")}未验证</span>`}
              ${e.kind ? html`<span>${icon("lucide:target")}${e.kind}</span>` : ""}${e.platform ? html`<span>${icon("lucide:monitor")}${e.platform}</span>` : ""}
              ${e.extra?.lang ? html`<span>${icon("lucide:file-code")}.${e.extra.lang}</span>` : ""}
              ${e.author ? html`<span>${icon("lucide:user")}${e.author}</span>` : ""}${e.date ? html`<span>${icon("lucide:calendar")}${fmtDate(e.date)}</span>` : ""}
              ${e.extra?.port ? html`<span>${icon("lucide:plug")}端口 ${e.extra.port}</span>` : ""}</div>
            ${cmd(`searchsploit -m ${e.reference}`)}
          </div>
          <div class="ac" style="flex-direction:column;align-items:flex-end">
            ${e.screenshot ? html`<img class="shot" src="${e.screenshot}" data-shot="${e.screenshot}" alt="screenshot" loading="lazy" onerror="this.remove()">` : ""}
            <div style="display:flex;gap:6px"><button class="btn sm" data-code="${e.raw_url}" data-title="EDB-${e.reference} — ${e.title}" data-orig="${e.url}">${icon("lucide:code")}源码</button>
            <button class="btn sm" data-u="${e.url}">${icon("lucide:external-link")}原页</button></div>
          </div></div>`)}</div>` : ""}

      ${nuc.length ? html`<div class="group-h">${icon("lucide:radar")}Nuclei 检测模板<span class="n">${nuc.length}</span></div>
        <div class="xl">${nuc.map((e) => html`<div class="x" style="grid-template-columns:42px minmax(0,1fr)">
          <div class="src">${icon("lucide:radar")}</div>
          <div class="bd"><b>${e.title}</b><div class="m"><span class="mono">${e.reference}</span>${e.extra?.severity ? html`<span>${icon("lucide:gauge")}${e.extra.severity}</span>` : ""}</div>
            ${e.detail ? html`<p>${e.detail}</p>` : ""}
            ${cmd(`nuclei -id ${c.id} -u https://<target>`)}${cmd(`nuclei -t ${e.reference} -l targets.txt -o findings.txt`)}
            <div class="tags" style="margin-top:10px"><button class="btn sm" data-code="${e.raw_url}" data-title="${e.reference}" data-orig="${e.url}">${icon("lucide:code")}查看模板</button>
            <button class="btn sm" data-u="${e.url}">${icon("si:github")}GitHub</button></div></div></div>`)}</div>` : ""}

      ${ghLive.length || ghExtra.length ? html`<div class="group-h">${icon("si:github")}GitHub 概念验证（PoC）与利用工具<span class="n">${(en?.github?.total ?? 0) || ghIdx.length}</span></div>
        <div class="xl">${ghLive.map((r) => html`<div class="x">
            <div class="src">${r.owner_avatar ? html`<img src="${r.owner_avatar}" alt="" style="width:42px;height:42px;border-radius:10px" onerror="this.remove()">` : icon("si:github")}</div>
            <div class="bd"><b>${r.name}</b>
              <div class="m"><span>${icon("lucide:star")}${fmtNum(r.stars)}</span><span>${icon("lucide:git-fork")}${fmtNum(r.forks)}</span>
                ${r.lang ? html`<span>${icon("lucide:file-code")}${r.lang}</span>` : ""}<span>${icon("lucide:clock")}更新于 ${ago(r.updated)}</span>
                ${r.archived ? html`<span>${icon("lucide:archive")}已归档</span>` : ""}</div>
              ${r.desc ? html`<p>${r.desc}</p>` : ""}</div>
            <div class="ac"><button class="btn sm" data-copy="git clone https://github.com/${r.name}.git">${icon("lucide:copy")}克隆命令</button><button class="btn sm" data-u="${r.url}">${icon("lucide:external-link")}打开</button></div></div>`)}
          ${ghExtra.map((g) => html`<div class="x"><div class="src">${icon("si:github")}</div>
            <div class="bd"><b>${g.reference}</b><div class="m"><span>${icon("lucide:list")}PoC-in-GitHub 索引</span></div></div>
            <div class="ac"><button class="btn sm" data-copy="git clone ${g.url}.git">${icon("lucide:copy")}克隆命令</button><button class="btn sm" data-u="${g.url}">${icon("lucide:external-link")}打开</button></div></div>`)}
        </div>` : ""}
      ${en?.cve?.exploits?.length ? html`<div class="group-h">${icon("lucide:message-square-warning")}CNA 官方利用说明</div>
        <div class="box">${en.cve.exploits.map((t) => html`<p class="desc s">${t}</p>`)}</div>` : ""}`;
  },

  patch(s) {
    const { d, enrich: en } = s;
    const v = d.vuln, c = v.card;
    const refs = Array.isArray(v.refs) ? v.refs : [];
    const patchy = refs.filter((r) => (r.tags || []).some((t) => /patch|vendor advisory|mitigation|release notes|fix/i.test(t)));
    const pk = dedupePkgs(d.packages);
    const mitig = d.cwes.flatMap((w) => (w.mitigations || []).filter((m) => typeof m === "object").slice(0, 4).map((m) => ({ ...m, cwe: w.id })));
    return html`<div class="cols"><div>
      ${c.kev ? html`<div class="box kev-box"><h3>${icon("lucide:siren")}CISA 强制处置指令</h3><p class="desc">${(s.showZh && s.tr?.fields?.kev_action) || v.kev_action}</p>
        <div class="muted" style="font-size:12.5px">美国联邦机构强制修复截止日：${fmtDate(v.kev_due)}。</div></div>` : ""}
      ${en?.cve?.solutions?.length ? html`<div class="box"><h3>${icon("lucide:badge-check")}厂商修复方案<span class="right">源自 CNA 档案</span></h3>${en.cve.solutions.map((t) => html`<p class="desc s" style="white-space:pre-line">${t}</p>`)}</div>` : ""}
      ${en?.cve?.workarounds?.length ? html`<div class="box"><h3>${icon("lucide:construction")}临时规避措施</h3>${en.cve.workarounds.map((t) => html`<p class="desc s" style="white-space:pre-line">${t}</p>`)}</div>` : ""}
      ${pk.length ? html`<div class="box"><h3>${icon("lucide:package-check")}升级以下受影响软件包<span class="right">OSV / GitHub Advisories</span></h3>
        <table class="data-table"><thead><tr><th>生态</th><th>软件包</th><th>引入版本</th><th>修复版本</th></tr></thead><tbody>
        ${pk.map((p) => html`<tr><td>${p.ecosystem}</td><td class="mono">${p.name}</td><td class="bad-v">${p.introduced || "—"}</td><td>${p.fixed ? html`<span class="fixed-v">${p.fixed}</span>` : html`<span class="faint">暂无补丁</span>`}</td></tr>`)}
        </tbody></table></div>` : ""}
      ${d.fix.length ? html`<div class="box"><h3>${icon("lucide:list-checks")}修复与加固清单</h3><div class="steps">${d.fix.map((f) => html`<div class="step"><div><b>${f.title}</b><p>${f.detail}</p>${f.command ? cmd(f.command) : ""}</div></div>`)}</div></div>` : ""}
      ${!pk.length && !d.fix.length && !patchy.length && !c.kev ? html`<div class="empty">${icon("lucide:shield-question")}<b>暂无公开补丁信息</b>请查阅参考链接与厂商官网安全公告。</div>` : ""}
    </div><div>
      ${patchy.length ? html`<div class="box"><h3>${icon("lucide:link")}补丁与厂商安全公告<span class="right">${patchy.length}</span></h3>
        <div class="ref-list">${patchy.map((r) => html`<a href="#" data-u="${r.url}">${icon("lucide:external-link", "s")}<span class="u">${host(r.url)}<span class="faint"> ${r.url.replace(/^https?:\/\/[^/]+/, "").slice(0, 60)}</span></span><span class="tg">${(r.tags || []).slice(0, 2).map((t) => html`<span>${t}</span>`)}</span></a>`)}</div></div>` : ""}
      ${mitig.length ? html`<div class="box"><h3>${icon("lucide:shield")}同类弱点缓解措施<span class="right">MITRE CWE</span></h3>
        ${mitig.slice(0, 6).map((m) => html`<div style="margin-bottom:12px"><div class="eyebrow" style="font-size:10px">${[].concat(m.phase || []).join(" · ")}${m.strategy ? " · " + m.strategy : ""}</div><p class="desc s" style="margin:4px 0 0">${m.description}</p></div>`)}</div>` : ""}
    </div></div>`;
  },

  tools(s) {
    const { d } = s;
    const order = ["recon", "detect", "exploit", "post", "analyze", "defend"];
    const groups = order.map((p) => [p, d.tools.filter((t) => t.phase === p)]).filter(([, l]) => l.length);
    return html`${groups.map(([p, list]) => html`<div class="group-h"><span class="phase ${p}">${PHASE_ZH[p] || p}</span><span class="n">${list.length} 款工具</span></div>
      <div class="tools">${list.map((t) => html`<div class="tool">
        <div class="hd"><div class="ti">${icon(t.icon, "l")}</div><div><b>${t.name}</b><div class="faint" style="font-size:11.5px">${host(t.url)}</div></div><button class="ibtn" data-u="${t.url}" style="margin-left:auto" title="访问项目主页">${icon("lucide:external-link")}</button></div>
        <p>${t.why}</p>${t.commands.map((c) => cmd(c))}
      </div>`)}</div>`)}
      ${!groups.length ? html`<div class="empty">${icon("lucide:wrench")}<b>暂无推荐工具</b></div>` : ""}
      <div id="v-practice" style="margin-top:18px;max-width:720px"></div>
      <p class="faint" style="font-size:12.5px;margin-top:10px">各工具的完整安装步骤、常用命令与联动脚本，详见 <a href="#/learn?t=tools" style="text-decoration:underline">实战武库 → 安全工具</a>。</p>`;
  },

  explain(s) {
    const { d } = s;
    return html`
      ${d.primers.map((p) => {
        const k = cat(p.slug);
        return html`<div class="box tint" style="--h:hsl(${k?.hue ?? 260} 60% 45%);margin-bottom:14px">
          <h3>${k ? icon(k.icon) : icon("lucide:graduation-cap")}${k?.name || p.slug} — 漏洞原理解析</h3>
          <div class="cols" style="grid-template-columns:minmax(0,1fr) minmax(0,1fr)">
            <div><div class="eyebrow">漏洞成因</div><p class="desc s">${p.root_cause}</p>
              <div class="eyebrow" style="margin-top:12px">利用手法</div><p class="desc s">${p.exploitation}</p>
              <div class="eyebrow" style="margin-top:12px">检测排查</div><p class="desc s">${p.detection}</p>
              <div class="eyebrow" style="margin-top:12px">CTF 实战要点</div><p class="desc s">${p.ctf_tips}</p></div>
            <div><div class="eyebrow">典型示例</div><pre class="code"><code>${p.example}</code></pre></div>
          </div></div>`;
      })}
      ${d.attack.length ? html`<div class="group-h">${icon("lucide:target")}MITRE ATT&CK — 攻击者如何借此推进<span class="n">${d.attack.length}</span></div>
        <div class="tools" style="margin-bottom:18px">${d.attack.map((t) => html`<div class="tool">
          <div class="hd"><div class="ti">${icon("lucide:target", "l")}</div><div style="min-width:0"><b><span class="mono">${t.id}</span> ${t.name}</b>
            <div class="faint" style="font-size:11.5px">${t.domain} · ${(t.tactics || []).map(TACTIC).join("、")}</div></div>
            <button class="ibtn" data-u="${t.url}" style="margin-left:auto">${icon("lucide:external-link")}</button></div>
          <p style="font-size:12px;color:var(--accent)">${t.why}</p>${t.comment ? html`<p>${t.comment}</p>` : ""}
          <p style="display:-webkit-box;-webkit-line-clamp:4;-webkit-box-orient:vertical;overflow:hidden">${t.description}</p>
          ${t.detection ? html`<div class="eyebrow" style="margin-top:10px">检测方法</div><p style="display:-webkit-box;-webkit-line-clamp:4;-webkit-box-orient:vertical;overflow:hidden">${t.detection}</p>` : ""}
          ${t.mitigations?.length ? html`<div class="eyebrow" style="margin-top:10px">缓解措施</div><div class="tags" style="margin-top:6px">${t.mitigations.map((m) => html`<span class="tag" title="${m.how || m.description}" style="cursor:help"><span class="mono">${m.id}</span>${m.name}</span>`)}</div>` : ""}
        </div>`)}</div>` : ""}
      ${d.cwes.map((w, wi) => {
        const tf = s.showZh && s.tr?.fields ? s.tr.fields : {};
        const cweName = (wi === 0 && tf.cwe0_name) || w.name;
        const cweDesc = (wi === 0 && tf.cwe0_desc) || w.description;
        return html`<div class="box" style="margin-bottom:14px">
        <h3>${icon("lucide:microscope")}<span class="mono">CWE-${w.id}</span> ${cweName}<span class="right">${w.abstraction}${w.likelihood ? ` · 发生概率 ${w.likelihood}` : ""}</span></h3>
        <p class="desc s">${cweDesc}</p>${w.extended ? html`<p class="desc s">${w.extended}</p>` : ""}
        ${w.consequences?.length ? html`<div class="eyebrow" style="margin:14px 0 8px">常见后果</div>
          <div class="vector">${w.consequences.filter((x) => typeof x === "object").map((x) => html`<div class="bad"><span>${[].concat(x.scope || []).join(", ")}</span><b>${[].concat(x.impact || []).join(", ")}</b></div>`)}</div>` : ""}
        ${w.detection?.length ? html`<div class="eyebrow" style="margin:16px 0 8px">检测手段</div>
          ${w.detection.filter((x) => typeof x === "object").slice(0, 5).map((x) => html`<p class="desc s"><b style="color:var(--text)">${x.method}</b>${x.effectiveness ? html` <span class="faint">(${x.effectiveness})</span>` : ""} — ${x.description}</p>`)}` : ""}
        ${w.examples?.length ? html`<div class="eyebrow" style="margin:16px 0 8px">真实案例</div>
          <div class="ref-list">${w.examples.filter((x) => typeof x === "object").slice(0, 8).map((x) => html`<a href="#" data-vid="${x.reference}"><span class="mono" style="color:var(--text)">${x.reference}</span><span class="u">${x.description}</span></a>`)}</div>` : ""}
        ${w.capec?.map((p) => html`<div class="box" style="margin-top:14px;background:var(--panel)">
          <h3>${icon("lucide:route")}<span class="mono">CAPEC-${p.id}</span> ${p.name}<span class="right">${p.likelihood ? `概率 ${p.likelihood}` : ""}${p.severity ? ` · 严重性 ${p.severity}` : ""}</span></h3>
          <p class="desc s">${p.description}</p>
          ${p.flow?.length ? html`<div class="eyebrow" style="margin:12px 0 10px">攻击流程</div><div class="steps">${p.flow.filter((x) => typeof x === "object").map((x) => html`<div class="step"><div>
            <b>${(x.description || "").replace(/^\[([^\]]+)\].*/s, "$1")}<span class="phase-lbl">${x.phase}</span></b>
            <p>${(x.description || "").replace(/^\[[^\]]+\]\s*/, "")}</p>
            ${x.technique?.length ? html`<ul>${x.technique.map((t) => html`<li>${t}</li>`)}</ul>` : ""}</div></div>`)}</div>` : ""}
          ${p.prerequisites?.length ? html`<div class="eyebrow" style="margin:14px 0 6px">前置条件</div><ul class="desc s" style="padding-left:18px;margin:0">${p.prerequisites.map((t) => html`<li>${typeof t === "string" ? t : JSON.stringify(t)}</li>`)}</ul>` : ""}
          ${p.skills?.length ? html`<div class="eyebrow" style="margin:14px 0 6px">所需技能</div>${p.skills.filter((x) => typeof x === "object").map((x) => html`<p class="desc s"><b style="color:var(--text)">${x.level}</b> — ${x.skill}</p>`)}` : ""}
        </div>`)}
      </div>`;
      })}
      ${!d.primers.length && !d.cwes.length && !d.attack.length ? html`<div class="empty">${icon("lucide:graduation-cap")}<b>暂无弱点分类映射</b>NVD 尚未将该漏洞关联至具体 CWE，不妨试试「AI 深度剖析」。</div>` : ""}`;
  },

  affected(s) {
    const { d, enrich: en } = s;
    const v = d.vuln;
    const nvdAff = Array.isArray(v.affected) ? v.affected : [];
    const live = en?.cve?.affected || [];
    const list = live.length ? live : nvdAff;
    const ver = (x) => {
      if (typeof x !== "object" || !x) return String(x ?? "");
      if (x.cpe) return `${x.from ? (x.from_excl ? "> " : "≥ ") + x.from : ""}${x.from && x.to ? " … " : ""}${x.to ? (x.to_incl ? "≤ " : "< ") + x.to : ""}` || "全部版本";
      let s2 = x.version || "";
      if (x.lessThan) s2 = `${s2 && s2 !== "0" ? s2 + " … " : ""}< ${x.lessThan}`;
      if (x.lessThanOrEqual) s2 = `${s2 && s2 !== "0" ? s2 + " … " : ""}≤ ${x.lessThanOrEqual}`;
      return `${s2}${x.status && x.status !== "affected" ? ` (${x.status === "unaffected" ? "不受影响" : x.status})` : ""}`;
    };
    return html`
      ${list.length ? html`<div class="box"><h3>${icon("lucide:boxes")}受影响产品<span class="right">${live.length ? "cve.org (CNA)" : "NVD"}</span></h3>
        <table class="data-table"><thead><tr><th>厂商</th><th>产品</th><th>受影响版本</th></tr></thead><tbody>
        ${list.slice(0, 60).map((a) => a.cpe ? html`<tr><td>${a.cpe.split(":")[3]}</td><td class="mono" style="font-size:12px">${a.cpe.split(":").slice(4, 6).join(" ")}</td><td class="bad-v">${ver(a)}</td></tr>`
          : html`<tr><td>${a.vendor}</td><td>${a.product}${a.package ? html` <span class="mono faint">${a.package}</span>` : ""}</td>
            <td>${(a.versions || []).slice(0, 8).map((x) => html`<div class="${x.status === "unaffected" ? "fixed-v" : "bad-v"}" style="font-size:12px">${ver(x)}</div>`)}${!(a.versions || []).length ? raw('<span class="faint">详见公告</span>') : ""}</td></tr>`)}
        </tbody></table></div>` : ""}
      ${d.packages.length ? html`<div class="box"><h3>${icon("lucide:package")}软件包安全公告<span class="right">OSV</span></h3>
        <table class="data-table"><thead><tr><th>生态</th><th>软件包</th><th>引入版本</th><th>修复版本</th><th>公告编号</th></tr></thead><tbody>
        ${d.packages.map((p) => html`<tr><td>${p.ecosystem}</td><td class="mono">${p.name}</td><td class="bad-v">${p.introduced || "—"}</td><td class="fixed-v">${p.fixed || "—"}</td>
          <td><a href="#" data-u="https://osv.dev/vulnerability/${p.advisory}" class="mono" style="font-size:12px;text-decoration:underline">${p.advisory}</a></td></tr>`)}
        </tbody></table></div>` : ""}
      ${Array.isArray(v.cpes) && v.cpes.length ? html`<div class="box"><h3>${icon("lucide:cpu")}CPE 匹配字符串<span class="right">${v.cpes.length}</span></h3>
        <div class="mono sel" style="font-size:12px;color:var(--text-2);line-height:1.9">${v.cpes.map((x) => html`<div>${x}</div>`)}</div></div>` : ""}
      ${!list.length && !d.packages.length ? html`<div class="empty">${icon("lucide:package-search")}<b>暂无结构化受影响产品数据</b>请参考漏洞描述与外部链接。</div>` : ""}`;
  },

  refs(s) {
    const { d, enrich: en } = s;
    const v = d.vuln, c = v.card;
    const refs = Array.isArray(v.refs) ? v.refs : [];
    const buckets = [
      ["利用代码与 PoC", /exploit/i, "lucide:bug"], ["补丁提交", /patch/i, "lucide:shield-check"],
      ["厂商安全公告", /vendor advisory|^advisory$/i, "lucide:building-2"], ["缓解与版本说明", /mitigation|release notes/i, "lucide:construction"],
      ["第三方深度分析", /third party|technical description|us government|report/i, "lucide:newspaper"],
      ["缺陷追踪与讨论", /issue|mailing|discussion/i, "lucide:message-square"],
    ];
    const used = new Set();
    const groups = buckets.map(([name, re, ic]) => {
      const l = refs.filter((r) => !used.has(r.url) && (r.tags || []).some((t) => re.test(t)));
      l.forEach((r) => used.add(r.url));
      return [name, ic, l];
    });
    groups.push(["其他参考", "lucide:link", refs.filter((r) => !used.has(r.url))]);
    const q = encodeURIComponent(c.id);
    const intel = c.id.startsWith("CVE-") ? [
      ["NVD 国家漏洞库", `https://nvd.nist.gov/vuln/detail/${c.id}`], ["cve.org 官方记录", `https://www.cve.org/CVERecord?id=${c.id}`],
      ["CISA KEV 目录", `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${q}`],
      ["Exploit-DB 检索", `https://www.exploit-db.com/search?cve=${c.id.slice(4)}`], ["AttackerKB 社区评估", `https://attackerkb.com/search?q=${q}`],
      ["GitHub 仓库检索", `https://github.com/search?q=${q}&type=repositories`], ["Vulners 漏洞库", `https://vulners.com/cve/${c.id}`],
      ["OpenCVE", `https://app.opencve.io/cve/${c.id}`], ["OSV 开源漏洞库", `https://osv.dev/vulnerability/${c.id}`],
      ["FIRST EPSS 接口", `https://api.first.org/data/v1/epss?cve=${c.id}`], ["Shodan Exploits", `https://exploits.shodan.io/?q=${q}`],
      ["MITRE CVE", `https://cve.mitre.org/cgi-bin/cvename.cgi?name=${c.id}`], ["CVE Details", `https://www.cvedetails.com/cve/${c.id}/`],
      ["VirusTotal", `https://www.virustotal.com/gui/search/${q}`], ["Vulnerability Lab", `https://www.google.com/search?q=site%3Avulnerability-lab.com+${q}`],
      ["Packet Storm", `https://packetstorm.news/search?q=${q}`], ["Rapid7 数据库", `https://www.rapid7.com/db/?q=${q}&type=nexpose`],
      ["Snyk 漏洞库", `https://security.snyk.io/vuln?search=${q}`], ["Vulhub 靶场检索", `https://github.com/search?q=repo%3Avulhub%2Fvulhub+${q}&type=code`],
      ["Google 搜寻利用", `https://www.google.com/search?q=${q}+exploit`],
    ] : [["OSV 开源漏洞库", `https://osv.dev/vulnerability/${c.id}`], ["GitHub 安全公告", `https://github.com/advisories/${c.id}`]];
    return html`<div class="cols"><div>
      ${groups.filter(([, , l]) => l.length).map(([name, ic, l]) => html`<div class="group-h">${icon(ic)}${name}<span class="n">${l.length}</span></div>
        <div class="box ref-list" style="padding:8px">${l.map((r) => html`<a href="#" data-u="${r.url}">${icon("lucide:external-link", "s")}<span class="u"><span style="color:var(--text)">${host(r.url)}</span><span class="faint"> ${r.url.replace(/^https?:\/\/[^/]+/, "").slice(0, 90)}</span></span><span class="tg">${(r.tags || []).slice(0, 3).map((t) => html`<span>${t}</span>`)}</span></a>`)}</div>`)}
      ${!refs.length ? html`<div class="empty">${icon("lucide:link")}<b>暂无参考链接</b></div>` : ""}
    </div><div>
      <div class="box"><h3>${icon("lucide:globe")}扩展外部检索</h3><div class="ref-list">${intel.map(([n, u]) => html`<a href="#" data-u="${u}">${icon("lucide:arrow-up-right", "s")}<span class="u" style="color:var(--text)">${n}</span><span class="tg"><span>${host(u)}</span></span></a>`)}</div></div>
    </div></div>`;
  },

  timeline(s) {
    const { d, enrich: en } = s;
    const v = d.vuln, c = v.card;
    const ev = [];
    if (en?.cve?.reserved) ev.push([en.cve.reserved, "CVE 编号保留", en.cve.assigner || ""]);
    if (c.published) ev.push([c.published, "正式披露", v.source === "osv" ? "安全公告" : "NVD"]);
    if (en?.cve?.published && !c.published) ev.push([en.cve.published, "正式披露（CVE 档案）", ""]);
    for (const t of en?.cve?.timeline || []) ev.push([t.time, t.value, "CNA"]);
    for (const e of d.exploits) if (e.date && SRC[e.source] && e.source !== "github") ev.push([e.date, `${SRC[e.source][0]}：${e.title}`, e.source === "metasploit" ? "公开披露日期" : "利用代码发布", e.source === "metasploit"]);
    if (c.kev_added) ev.push([c.kev_added, "列入 CISA KEV — 确认在野活跃利用", "CISA", true]);
    if (v.kev_due) ev.push([v.kev_due, "CISA 强制修复截止日", "联邦机构"]);
    if (v.modified) ev.push([v.modified, "最近一次修订", "NVD"]);
    if (en?.cve?.updated) ev.push([en.cve.updated, "CVE 档案更新", "cve.org"]);
    ev.sort((a, b) => String(a[0]).localeCompare(String(b[0])));
    return html`<div class="box" style="max-width:820px"><div class="timeline">${ev.map(([t, l, sub, red]) => html`<div class="ev ${red ? "red" : ""}"><b>${l}</b><span>${fmtDate(t)}${sub ? " · " + sub : ""}</span></div>`)}</div></div>`;
  },

  notes(s) {
    return html`<div style="max-width:900px"><div class="field"><label>个人研究笔记 — 仅存本地，支持 Markdown</label>
      <textarea class="input" id="v-note" placeholder="记录信息收集线索、实测有效的 Payload、Flag 或参考链接…">${s.d.note}</textarea></div>
      <div class="faint" id="v-note-st" style="font-size:12px">编辑后自动保存。</div></div>`;
  },

  ai(s) {
    const set = store.settings;
    const prov = set?.ai_provider || "local_agy";
    const keyless = prov === "local_agy" || prov === "local_gemini";
    return html`<div style="max-width:980px">
      <div class="box tint" style="--h:hsl(275 60% 50%)"><h3>${icon("lucide:sparkles")}AI 深度剖析</h3>
        <p class="desc s">基于 CVEDeck 本地情报库掌握的全部信息，为你生成一份完整的漏洞深度报告——涵盖漏洞根因、利用路径、检测方法、补丁修复与 CTF 切入视角。
        ${keyless ? `当前使用本地免密钥受限只读引擎（${prov}${set?.ai_model ? " · " + set.ai_model : ""}）。` : `调用你自备的 API 密钥（${prov}${set?.ai_model ? " · " + set.ai_model : ""}）。`}AI 输出仅供参考，一切以其他标签页中的原始权威情报为准。</p>
        ${keyless || set?.ai_key_set ? "" : html`<p class="desc s" style="color:var(--yellow)">尚未配置 API 密钥 — 请前往「偏好设置」填写，或切换至免密钥的本地 AGY 引擎。</p>`}
        <div style="display:flex;gap:8px;margin-top:10px"><input class="input" id="v-q" placeholder="可选：输入具体追问（例如：如何在 CTF 题中构造该漏洞的利用链？）" style="flex:1">
        <button class="btn accent" id="v-ai">${icon("lucide:sparkles")}开始生成</button></div></div>
      <div class="faint" id="v-ai-meta" style="font-size:12px;margin:12px 2px 6px"></div>
      <div class="box md" id="v-ai-out" style="display:none"></div></div>`;
  },
};

function renderDevoxBox(dx, dz) {
  const packs = dx?.matched_packs || [];
  const h1s = dx?.related_h1 || [];
  const rags = dx?.related_rag || [];
  if (!packs.length && !h1s.length && !rags.length) return "";
  return html`<div class="box" style="margin-top:14px">
    <h3>${icon("lucide:book-open")}关联排查专题与案例<span class="right"><a href="#/learn?t=packs">实战武库 →</a></span></h3>
    ${packs.length ? html`<div class="tags" style="margin-bottom:10px">${packs.map((p) => {
      const lp = localizedPack(p, dz);
      return html`<a class="tag" href="#/learn/pack/${encodeURIComponent(p.id)}">${icon(lp.icon)}${lp.title}</a>`;
    })}</div>` : ""}
    ${h1s.length ? html`<div class="ref-list">${h1s.slice(0, 5).map((h) => html`<a href="#/learn/h1/${encodeURIComponent(h.report_id)}">${icon("lucide:file-text", "s")}<span class="u" style="color:var(--text)">${h.title || h.headline || h.report_id}</span><span class="tg">${h.program ? html`<span>${h.program}</span>` : ""}</span></a>`)}</div>` : ""}
    ${rags.length ? html`<div class="ref-list" style="margin-top:6px">${rags.slice(0, 3).map((r) => html`<a href="#/learn/rag/${encodeURIComponent(r.extraction_id)}">${icon("lucide:microscope", "s")}<span class="u" style="color:var(--text)">${r.title || r.vuln_class || "根因条目"}</span><span class="tg">${r.cwe_id ? html`<span>${r.cwe_id}</span>` : ""}</span></a>`)}</div>` : ""}
  </div>`;
}

function dedupePkgs(pk) {
  const m = new Map();
  for (const p of pk) {
    const k = `${p.ecosystem}|${p.name}|${p.fixed}`;
    if (!m.has(k)) m.set(k, p);
  }
  return [...m.values()];
}

function after(pane, s) {
  for (const pre of $$("pre.code code", pane)) window.hljs?.highlightElement(pre);
  wireRows(pane);
  if (s.tab === "notes") {
    const ta = $("#v-note", pane);
    let t;
    ta.addEventListener("input", () => {
      $("#v-note-st", pane).textContent = "保存中…";
      clearTimeout(t);
      t = setTimeout(async () => {
        await invoke("save_note", { id: s.d.vuln.card.id, body: ta.value });
        s.d.note = ta.value;
        $("#v-note-st", pane).textContent = "已自动保存。";
        document.dispatchEvent(new CustomEvent("library-changed"));
      }, 500);
    });
  }
  if (s.tab === "ai") {
    const out = $("#v-ai-out", pane);
    const renderMd = (md) => {
      out.style.display = "block";
      out.innerHTML = window.DOMPurify.sanitize(window.marked.parse(md));
      for (const pre of $$("pre code", out)) window.hljs?.highlightElement(pre);
      for (const a of $$("a", out)) { const u = a.getAttribute("href"); a.onclick = (ev) => { ev.preventDefault(); if (u) openUrl(u); }; }
    };
    const applyAiCached = (c) => {
      if (!c?.text || !document.body.contains(out)) return;
      renderMd(c.text);
      $("#v-ai-meta", pane).textContent = `${c.auto ? "同步后自动生成于" : "生成于"} ${ago(c.at)} · ${c.provider}${c.model ? " · " + c.model : ""}`;
      $("#v-ai", pane).innerHTML = String(html`${icon("lucide:refresh-cw")}重新生成`);
    };
    if (s.d.cached_ai?.text) {
      applyAiCached(s.d.cached_ai);
    } else {
      invoke("ai_cached", { id: s.d.vuln.card.id }).then((c) => {
        if (c?.text) s.d.cached_ai = c;
        applyAiCached(c);
      }).catch(() => {});
    }
    $("#v-ai", pane).onclick = async (e) => {
      const b = e.currentTarget;
      b.disabled = true;
      b.innerHTML = '<span class="loader"></span> 深度剖析中…';
      out.style.display = "block";
      out.innerHTML = '<span class="loader"></span>';
      try {
        const md = await invoke("ai_explain", { id: s.d.vuln.card.id, question: $("#v-q", pane).value });
        renderMd(md);
        $("#v-ai-meta", pane).textContent = "刚刚生成";
      } catch (err) {
        out.innerHTML = String(html`<p style="color:var(--red)">${String(err)}</p>`);
      }
      b.disabled = false;
      b.innerHTML = String(html`${icon("lucide:sparkles")}开始生成`);
    };
  }
}
