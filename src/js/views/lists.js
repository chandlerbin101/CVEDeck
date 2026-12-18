import { practiceBox } from "./learn.js";
// List ("see all"), browse (all categories), category page, search, library.

import { html, raw, icon, invoke, go, $, $$, esc, fmtNum, fmtCompact, cat, store, parseHash, openUrl } from "../core.js";
import {
  infiniteTracks, filterBar, wireFilters, wireCards, gradient, card, cover, shelf, wireRows, trackTable, catArt,
} from "../ui.js";

// ------------------------------------------------------------------ list
export async function list({ view, query }) {
  let f = {};
  try { f = JSON.parse(query.get("f") || "{}"); } catch {}
  f.sort = f.sort || "new";
  const title = query.get("t") || "漏洞列表";
  view.className = "view";
  view.innerHTML = String(html`
    <div style="padding:10px 0 4px"><div class="eyebrow">专题合集</div><h1 class="h-xl" style="font-size:42px">${title}</h1>
    <div class="muted" id="l-total" style="margin-top:6px">&nbsp;</div></div>
    <div id="l-f">${filterBar(f)}</div><div id="l-t"></div>`);
  const load = () => infiniteTracks($("#l-t", view), (offset, limit) => invoke("list", { filters: f, offset, limit }), {
    onTotal: (t) => ($("#l-total", view).textContent = `共 ${fmtNum(t)} 个漏洞`),
  });
  wireFilters($("#l-f", view), f, () => {
    history.replaceState(null, "", `#/list?f=${encodeURIComponent(JSON.stringify(f))}&t=${encodeURIComponent(title)}`);
    load();
  });
  wireCards($("#l-t", view));
  await load();
}

// ------------------------------------------------------------------ browse
export const GROUPS = [
  ["domain", "CTF 与渗透攻防领域", "按漏洞所处业务场景与攻防赛道划分，契合 CTF 赛题与实战视角"],
  ["class", "漏洞成因类型", "直击问题本质——从 SQL 注入、反序列化到释放后重用（UAF）"],
  ["lang", "编程语言与运行时", "按存在漏洞的代码语言与运行环境归类，涵盖 C/C++ 至 Solidity"],
];

export function tile(k) {
  return html`<div class="tile" data-cat="${k.slug}" title="${k.tagline}">
    <div class="bg" style="background:${gradient(k.hue, 50, 22)}"></div>
    <b>${k.name}</b><small>${k.count ? fmtCompact(k.count) + " 漏洞" : "—"}${k.kev ? ` · ${fmtCompact(k.kev)} KEV` : ""}</small>
    <div class="art">${icon(k.icon)}</div>
  </div>`;
}

export async function browse({ view }) {
  view.className = "view";
  view.innerHTML = String(html`
    <div style="padding:10px 0 0"><div class="eyebrow">分类总览</div><h1 class="h-xl" style="font-size:44px">全部安全分类</h1>
    <p class="lead" style="margin-top:8px">共收录 ${store.cats.length} 个分类维度。每条漏洞均依据 CWE 弱点、受影响产品（CPE）、软件生态、利用元数据与漏洞描述自动归类——多数漏洞会同时归属多个维度。</p></div>
    ${GROUPS.map(([g, t, s]) => {
      const list = store.cats.filter((c) => c.group === g).sort((a, b) => b.count - a.count);
      return html`<div class="section-title"><h2>${t}</h2><span>${list.length} 项 · ${s}</span></div><div class="tiles">${list.map(tile)}</div>`;
    })}`);
  view.addEventListener("click", (e) => {
    const t = e.target.closest("[data-cat]");
    if (t) go("/c/" + t.dataset.cat);
  });
}

// ------------------------------------------------------------------ category
export async function category({ view, params, query, isCurrent }) {
  const slug = params[0];
  const pre = cat(slug);
  view.className = "view flush";
  if (pre) {
    view.style.setProperty("--h", `hsl(${pre.hue} 60% 45%)`);
    view.innerHTML = String(html`
      <div class="hero">
        <div class="bg" style="background:${gradient(pre.hue, 46, 12)}"></div>
        <div class="art icon" style="background:${gradient(pre.hue, 58, 26)}">${icon(pre.icon)}</div>
        <div class="meta">
          <div class="eyebrow" style="color:rgba(255,255,255,.8)">${pre.group === "lang" ? "语言与运行时" : pre.group === "class" ? "漏洞类型" : "攻防领域"}</div>
          <div class="title">${pre.name}</div>
          <div class="line" style="font-size:15px">${pre.tagline}</div>
          <div class="line">${pre.count ? html`<b>${fmtNum(pre.count)} 个漏洞</b>` : raw('<span class="loader" style="width:14px;height:14px"></span>')}</div>
        </div>
      </div>`);
  } else {
    view.innerHTML = String(html`<div class="hero"><div class="bg skeleton" style="border-radius:0"></div></div>`);
  }
  const data = await invoke("category", { slug });
  if (!isCurrent()) return;
  const k = { ...data.category, ...(cat(slug) || {}) };
  const s = data.stats;
  const f = { category: slug, sort: query.get("sort") || "heat" };
  view.className = "view flush";
  view.style.setProperty("--h", `hsl(${k.hue} 60% 45%)`);
  const p = data.primer;
  view.innerHTML = String(html`
    <div class="hero">
      <div class="bg" style="background:${gradient(k.hue, 46, 12)}"></div>
      <div class="art icon" style="background:${gradient(k.hue, 58, 26)}">${icon(k.icon)}</div>
      <div class="meta">
        <div class="eyebrow" style="color:rgba(255,255,255,.8)">${k.group === "lang" ? "语言与运行时" : k.group === "class" ? "漏洞类型" : "攻防领域"}</div>
        <div class="title">${k.name}</div>
        <div class="line" style="font-size:15px">${k.tagline}</div>
        <div class="line"><b>${fmtNum(s.total)} 个漏洞</b><span class="dotsep"></span>${fmtNum(s.kev)} 已在野利用<span class="dotsep"></span>${fmtNum(s.exploits)} 已有公开 EXP<span class="dotsep"></span>${fmtNum(s.msf)} Metasploit<span class="dotsep"></span>今年新增 ${fmtNum(s.this_year)}</div>
      </div>
    </div>
    <div class="under-hero" style="--hero-fade:linear-gradient(180deg, hsl(${k.hue} 45% 18% / .55), transparent)">
      <div class="actions">
        <button class="play" id="c-play" title="查看最热漏洞">${icon("lucide:play")}</button>
        <button class="btn" id="c-kev">${icon("lucide:flame")}仅看在野利用</button>
        <button class="btn" id="c-msf">${icon("lucide:crosshair")}含 Metasploit 模块</button>
      </div>
      <div style="padding:0 28px">
        <div class="cols" style="margin:8px 0 26px">
          <div class="box tint">
            <h3>${icon("lucide:book-open")}关于${k.name}</h3>
            <p class="desc s">${k.description}</p>
            ${p ? html`
              <div class="group-h" style="font-size:14px;margin-top:16px">${icon("lucide:microscope")}漏洞成因</div><p class="desc s">${p.root_cause}</p>
              <div class="group-h" style="font-size:14px">${icon("lucide:swords")}利用手法</div><p class="desc s">${p.exploitation}</p>
              <div class="group-h" style="font-size:14px">${icon("lucide:flag")}CTF 实战要点</div><p class="desc s">${p.ctf_tips}</p>` : ""}
          </div>
          <div>
            ${p ? html`<div class="box"><h3>${icon("lucide:code")}典型示例</h3><pre class="code"><code>${p.example}</code></pre></div>` : ""}
            ${data.products.length ? html`<div class="box"><h3>${icon("lucide:package")}高频受影响产品</h3>
              <div class="tags">${data.products.map((x) => html`<span class="tag" data-q="${x.product}">${x.product}<span class="faint mono">${x.count}</span></span>`)}</div></div>` : ""}
            <div id="c-practice"></div>
          </div>
        </div>
        ${data.featured.length ? shelf({ key: "featured", title: "必知精选", subtitle: `入门与实战中不可错过的${k.name}代表漏洞`, items: data.featured }) : ""}
        <div class="section-title" style="margin-top:6px"><h2>全部${k.name}</h2><span id="c-total"></span></div>
        <div id="c-f">${filterBar(f)}</div>
        <div id="c-t"></div>
      </div>
    </div>`);
  for (const pre of $$("pre code", view)) window.hljs?.highlightElement(pre);
  practiceBox([slug]).then((h) => { const el = $("#c-practice", view); if (el) { el.innerHTML = h; el.onclick = (e) => { const u = e.target.closest("[data-u]"); if (u) { e.preventDefault(); openUrl(u.dataset.u); } }; } });
  wireRows(view);
  wireCards(view);
  $$("[data-q]", view).forEach((t) => (t.onclick = () => go("/search?q=" + encodeURIComponent(t.dataset.q))));
  $("#c-play", view).onclick = () => data.featured[0] && go("/v/" + data.featured[0].id);
  const load = () => infiniteTracks($("#c-t", view), (offset, limit) => invoke("list", { filters: f, offset, limit }), {
    onTotal: (t) => ($("#c-total", view).textContent = `共匹配 ${fmtNum(t)} 条`),
  });
  wireFilters($("#c-f", view), f, load);
  $("#c-kev", view).onclick = () => { f.kev = !f.kev; $("#c-f", view).innerHTML = String(filterBar(f)); load(); };
  $("#c-msf", view).onclick = () => { f.msf = !f.msf; $("#c-f", view).innerHTML = String(filterBar(f)); load(); };
  await load();
}

// ------------------------------------------------------------------ search
export async function search({ view, query, isCurrent }) {
  const q = (query.get("q") || "").trim();
  const input = $("#search");
  if (input && document.activeElement !== input) input.value = q;
  view.className = "view";
  if (!q) {
    view.innerHTML = String(html`<div style="padding-top:8px"><h1 class="h-m" style="margin-bottom:14px">浏览全部分类</h1>
      ${GROUPS.map(([g, t]) => html`<div class="section-title"><h2 style="font-size:19px">${t}</h2></div>
        <div class="tiles">${store.cats.filter((c) => c.group === g).sort((a, b) => b.count - a.count).map(tile)}</div>`)}</div>`);
    view.addEventListener("click", (e) => { const t = e.target.closest("[data-cat]"); if (t) go("/c/" + t.dataset.cat); });
    return;
  }
  const f = { sort: "" };
  const ql = q.toLowerCase();
  const cats = store.cats.filter((c) => c.name.toLowerCase().includes(ql) || c.slug.includes(ql) || (c.tagline || "").toLowerCase().includes(ql)).slice(0, 8);
  view.innerHTML = String(html`<div id="s-f">${filterBar({ ...f, sort: "heat" })}</div><div id="s-r"><div style="padding:30px;text-align:center"><span class="loader"></span></div></div>`);
  const run = async () => {
    const rows = await invoke("search", { query: q, filters: f, limit: 300 });
    if (!isCurrent()) return;
    const top = rows[0];
    $("#s-r", view).innerHTML = String(html`
      ${cats.length ? html`<div class="section-title" style="margin-top:4px"><h2 style="font-size:20px">相关分类</h2></div><div class="tiles" style="margin-bottom:10px">${cats.map(tile)}</div>` : ""}
      ${top ? html`
        <div class="cols" style="grid-template-columns:minmax(300px,420px) minmax(0,1fr);margin-top:14px">
          <div><div class="section-title" style="margin-top:0"><h2 style="font-size:20px">最佳匹配</h2></div>
            <div class="card" data-id="${top.id}" style="padding:20px;background:var(--panel-2)">
              <div style="display:flex;gap:18px;align-items:center"><div class="cv" style="width:110px;flex:none">${cover(top)}</div>
              <div style="min-width:0"><div class="mono faint" style="font-size:12px">${top.id}</div><div style="font-size:22px;font-weight:800;letter-spacing:-.02em;line-height:1.15">${top.title}</div>
              <div class="muted" style="font-size:13px;margin-top:6px">${[top.vendor, top.product].filter(Boolean).join(" · ")}</div></div></div>
              <p class="desc s" style="margin-top:14px;display:-webkit-box;-webkit-line-clamp:4;-webkit-box-orient:vertical;overflow:hidden">${top.summary}</p>
            </div></div>
          <div style="min-width:0"><div class="section-title" style="margin-top:0"><h2 style="font-size:20px">相关漏洞</h2><span>共 ${fmtNum(rows.length)}${rows.length >= 300 ? "+" : ""} 条结果</span></div>
            ${trackTable(rows.slice(0, 300))}</div>
        </div>` : html`<div class="empty">${icon("lucide:search-x")}<b>未找到与“${q}”相关的结果</b>试试输入 CVE 编号、产品名称、厂商或漏洞类型。</div>`}`);
  };
  wireFilters($("#s-f", view), f, run);
  wireCards($("#s-r", view));
  $("#s-r", view).addEventListener("click", (e) => { const t = e.target.closest("[data-cat]"); if (t) go("/c/" + t.dataset.cat); });
  await run();
}

// ------------------------------------------------------------------ library
export async function library({ view, query, isCurrent }) {
  const tab = query.get("tab") || "saved";
  view.className = "view";
  view.innerHTML = String(html`
    <div style="padding:10px 0 4px"><div class="eyebrow">个人资料库</div><h1 class="h-xl" style="font-size:42px">我的收藏</h1></div>
    <div style="padding:36px;text-align:center"><span class="loader"></span></div>`);
  const data = await invoke("library");
  if (isCurrent && !isCurrent()) return;
  const tabs = [["saved", "已收藏", "lucide:bookmark"], ["notes", "我的笔记", "lucide:notebook-pen"], ["history", "浏览历史", "lucide:history"]];
  const rows = data[tab] || [];
  view.className = "view";
  view.innerHTML = String(html`
    <div style="padding:10px 0 4px"><div class="eyebrow">个人资料库</div><h1 class="h-xl" style="font-size:42px">我的收藏</h1></div>
    <div class="filters">${tabs.map(([k, l, i]) => html`<button class="chipf ${k === tab ? "on" : ""}" data-tab="${k}">${icon(i)}${l}<span class="mono faint">${data[k].length}</span></button>`)}</div>
    ${rows.length ? trackTable(rows) : html`<div class="empty">${icon(tabs.find((t) => t[0] === tab)[2])}<b>暂无记录</b>
      ${tab === "saved" ? "在任意漏洞详情页点击书签按钮即可加入收藏。" : tab === "notes" ? "在任意漏洞详情页写下的研究笔记都会安全保存在本地。" : "你查阅过的漏洞会自动记录在这里。"}</div>`}`);
  $$("[data-tab]", view).forEach((b) => (b.onclick = () => go("/library?tab=" + b.dataset.tab)));
  wireCards(view);
}
