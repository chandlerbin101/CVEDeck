// Products hub and product page: every version of a product and what hits it.

import { html, raw, icon, invoke, go, $, $$, fmtNum, fmtCompact, fmtDate } from "../core.js";
import { gradient, trackTable, wireCards, filterBar, wireFilters, shelf, wireRows } from "../ui.js";

const FEATURED = [
  ["php", "php"], ["python", "python"], ["mysql", "mysql"], ["postgresql", "postgresql"], ["openssl", "openssl"],
  ["linux", "linux_kernel"], ["apache", "http_server"], ["f5", "nginx"], ["wordpress", "wordpress"], ["google", "chrome"],
  ["microsoft", "windows_10"], ["microsoft", "exchange_server"], ["google", "android"], ["apple", "iphone_os"],
  ["oracle", "mysql"], ["nodejs", "node.js"], ["apache", "tomcat"], ["jenkins", "jenkins"], ["mariadb", "mariadb"],
  ["redis", "redis"], ["mongodb", "mongodb"], ["sudo_project", "sudo"], ["openbsd", "openssh"], ["samba", "samba"],
  ["apache", "log4j"], ["vmware", "esxi"], ["fortinet", "fortios"], ["paloaltonetworks", "pan-os"], ["gitlab", "gitlab"], ["docker", "docker"],
];

const NAMES = { php: "PHP", mysql: "MySQL", postgresql: "PostgreSQL", openssl: "OpenSSL", openssh: "OpenSSH", http_server: "HTTP Server", linux_kernel: "Linux kernel",
  "node.js": "Node.js", nginx: "nginx", wordpress: "WordPress", iphone_os: "iOS", "pan-os": "PAN-OS", fortios: "FortiOS", esxi: "ESXi", gitlab: "GitLab", mariadb: "MariaDB",
  mongodb: "MongoDB", jenkins: "Jenkins", log4j: "Log4j", f5: "F5", paloaltonetworks: "Palo Alto Networks", sudo_project: "sudo project", openbsd: "OpenBSD", vmware: "VMware" };
const pretty = (s) => NAMES[s] || s.replace(/_/g, " ").replace(/\b([a-z])/g, (m) => m.toUpperCase());
const hueFor = (s) => { let h = 0; for (const c of s) h = (h * 31 + c.charCodeAt(0)) % 360; return h; };
const href = (p) => `/p/${encodeURIComponent(p.vendor)}/${encodeURIComponent(p.product)}`;

function prodTile(p) {
  const hue = hueFor(p.vendor + p.product);
  return html`<a class="tile" href="#${href(p)}" style="aspect-ratio:1.9">
    <div class="bg" style="background:${gradient(hue, 46, 18)}"></div>
    <b>${pretty(p.product)}</b><small>${pretty(p.vendor)} · ${fmtCompact(p.count)} 漏洞${p.kev ? ` · ${p.kev} KEV` : ""}</small>
    <div class="art">${icon(p.part === "o" ? "lucide:monitor" : p.part === "h" ? "lucide:cpu" : "lucide:package")}</div></a>`;
}

export async function productsHub({ view, query, isCurrent }) {
  const q = query.get("q") || "";
  view.className = "view";
  view.innerHTML = String(html`
    <div style="padding:10px 0 6px"><div class="eyebrow">产品矩阵</div><h1 class="h-xl" style="font-size:44px">全产品版本漏洞图谱</h1>
    <p class="lead" style="margin-top:8px">选定任意软件产品及其版本号，即可一键查看依据 NVD CPE 版本区间推演出的全部受影响漏洞。</p></div>
    <label class="search-box" style="margin:14px 0 6px;max-width:560px">${icon("lucide:search")}<input id="p-q" value="${q}" placeholder="输入产品名：php、mysql、openssl、nginx、exchange…" autocomplete="off"></label>
    <div id="p-res"></div>`);
  const res = $("#p-res", view);
  const run = async (term) => {
    if (!term) {
      const all = await invoke("products", { query: "", limit: 400 });
      if (!isCurrent()) return;
      const byKey = new Map(all.map((p) => [p.vendor + "|" + p.product, p]));
      const featured = [];
      for (const [v, p] of FEATURED) {
        const hit = byKey.get(v + "|" + p) || all.find((x) => x.product === p);
        if (hit && !featured.includes(hit)) featured.push(hit);
      }
      res.innerHTML = String(html`
        <div class="section-title"><h2>实战高频栈</h2><span>CTF 赛场与渗透测试最常碰到的技术组件</span></div>
        <div class="tiles">${featured.map(prodTile)}</div>
        <div class="section-title"><h2>漏洞高发榜</h2><span>按收录 CVE 总数排序</span></div>
        <div class="tiles">${all.slice(0, 60).map(prodTile)}</div>`);
      return;
    }
    const rows = await invoke("products", { query: term, limit: 120 });
    res.innerHTML = String(rows.length ? html`<div class="tiles" style="margin-top:14px">${rows.map(prodTile)}</div>`
      : html`<div class="empty">${icon("lucide:package-search")}<b>未找到匹配“${term}”的产品</b></div>`);
  };
  let t;
  $("#p-q", view).addEventListener("input", (e) => {
    clearTimeout(t);
    t = setTimeout(() => { history.replaceState(null, "", "#/products" + (e.target.value ? "?q=" + encodeURIComponent(e.target.value) : "")); run(e.target.value.trim()); }, 200);
  });
  await run(q);
}

export async function productPage({ view, params, query, isCurrent }) {
  const [vendor, product] = params;
  view.className = "view flush";
  view.innerHTML = String(html`<div class="hero"><div class="bg skeleton" style="border-radius:0"></div></div>`);
  const d = await invoke("product", { vendor, product });
  if (!isCurrent()) return;
  const hue = hueFor(vendor + product);
  const s = d.summary || {};
  const allVersions = d.branches.flatMap((b) => b.versions);
  let current = query.get("v") || allVersions[0]?.version || "";
  const f = { sort: "heat" };
  view.innerHTML = String(html`
    <div class="hero">
      <div class="bg" style="background:${gradient(hue, 42, 10)}"></div>
      <div class="art icon" style="background:${gradient(hue, 56, 24)}">${icon(s.part === "o" ? "lucide:monitor" : s.part === "h" ? "lucide:cpu" : "lucide:package")}</div>
      <div class="meta">
        <div class="eyebrow" style="color:rgba(255,255,255,.8)">${pretty(vendor)}</div>
        <div class="title">${pretty(product)}</div>
        <div class="line"><b>${fmtNum(s.count || 0)} 个漏洞</b><span class="dotsep"></span>${fmtNum(s.kev || 0)} 已在野利用<span class="dotsep"></span>${fmtNum(s.critical || 0)} 严重<span class="dotsep"></span>已追踪 ${fmtNum(d.versions)} 个版本${s.latest ? html`<span class="dotsep"></span>最新披露 ${fmtDate(s.latest)}` : ""}</div>
      </div>
    </div>
    <div class="under-hero" style="--hero-fade:linear-gradient(180deg, hsl(${hue} 40% 14% / .6), transparent)">
      <div style="padding:22px 28px 0">
        ${d.hot.length >= 3 ? shelf({ key: "hot", title: "最高危漏洞", subtitle: "覆盖全部版本，按热度降序排列", items: d.hot }) : ""}
        <div class="section-title" style="margin-top:4px"><h2>版本列表</h2><span>共 ${d.branches.length} 条分支 — 点选具体版本查看</span></div>
        <div class="cols" style="grid-template-columns:240px minmax(0,1fr)">
          <div class="box" style="padding:8px;max-height:540px;overflow:auto" id="pp-br">${d.branches.map((b) => {
            const max = Math.max(...b.versions.map((v) => v.total));
            return html`<div class="lib-item" data-br="${b.branch}"><div class="t" style="flex:1"><b class="mono">${b.branch}</b><span>${b.versions.length} 个版本 · 最高 ${max} 个漏洞</span></div></div>`;
          })}</div>
          <div><div class="tags" id="pp-vs" style="margin-bottom:12px"></div>
            <div class="box" style="padding:14px 18px;margin-bottom:12px" id="pp-sum"></div></div>
        </div>
        <div id="pp-f">${filterBar(f)}</div>
        <div id="pp-t"></div>
      </div>
    </div>`);
  if (!d.branches.length) {
    $("#pp-t", view).innerHTML = String(html`<div class="empty">${icon("lucide:package-search")}<b>暂无版本区间数据</b>NVD 尚未收录该产品的结构化版本范围。</div>`);
  }
  wireRows(view);
  wireCards(view);
  const showBranch = (br) => {
    $$("#pp-br [data-br]", view).forEach((x) => x.classList.toggle("on", x.dataset.br === br));
    const b = d.branches.find((x) => x.branch === br);
    if (!b) return;
    $("#pp-vs", view).innerHTML = String(html`${b.versions.map((v) => html`<span class="tag mono ${v.version === current ? "on" : ""}" data-v="${v.version}" style="${v.version === current ? "background:var(--text);color:var(--void)" : ""}">${v.version}<span class="faint">${v.total}</span>${v.kev ? html`<span style="color:var(--red)">${v.kev}</span>` : ""}</span>`)}`);
  };
  const branchOf = (ver) => d.branches.find((b) => b.versions.some((v) => v.version === ver))?.branch;
  const load = async () => {
    if (!current) return;
    history.replaceState(null, "", `#${href({ vendor, product })}?v=${encodeURIComponent(current)}`);
    showBranch(branchOf(current));
    const row = allVersions.find((v) => v.version === current) || {};
    $("#pp-sum", view).innerHTML = String(html`<div style="display:flex;gap:26px;flex-wrap:wrap;align-items:center">
      <div><div class="eyebrow">当前选中版本</div><div class="mono" style="font-size:22px;font-weight:800">${pretty(product)} ${current}</div></div>
      <div class="stat" style="align-items:flex-start"><b>${row.total ?? 0}</b><span>漏洞总数</span></div>
      <div class="stat" style="align-items:flex-start"><b style="color:var(--sev-critical)">${row.critical ?? 0}</b><span>严重</span></div>
      <div class="stat" style="align-items:flex-start"><b style="color:var(--red)">${row.kev ?? 0}</b><span>在野利用</span></div>
      <div class="stat" style="align-items:flex-start"><b>${row.exploit ?? 0}</b><span>公开 EXP</span></div></div>`);
    $("#pp-t", view).innerHTML = '<div style="padding:30px;text-align:center"><span class="loader"></span></div>';
    const rows = await invoke("product_version", { vendor, product, version: current, filters: f });
    if (!document.body.contains(view)) return;
    // counts for exactly this version (it may sit between the versions NVD names)
    const nums = $$("#pp-sum .stat b", view);
    if (nums.length === 4 && !Object.keys(f).some((k) => k !== "sort" && f[k] && (!Array.isArray(f[k]) || f[k].length))) {
      nums[0].textContent = rows.length;
      nums[1].textContent = rows.filter((r) => r.severity === "CRITICAL").length;
      nums[2].textContent = rows.filter((r) => r.kev).length;
      nums[3].textContent = rows.filter((r) => r.n_edb + r.n_msf + r.n_nuclei + r.n_poc > 0).length;
    }
    $("#pp-t", view).innerHTML = String(rows.length ? trackTable(rows) : html`<div class="empty">${icon("lucide:shield-check")}<b>暂无匹配漏洞</b>${current} 版本在当前筛选条件下未命中已知漏洞。</div>`);
  };
  $("#pp-br", view).onclick = (e) => {
    const b = e.target.closest("[data-br]");
    if (!b) return;
    const br = d.branches.find((x) => x.branch === b.dataset.br);
    current = br.versions[0].version;
    load();
  };
  $("#pp-vs", view).onclick = (e) => { const t = e.target.closest("[data-v]"); if (t) { current = t.dataset.v; load(); } };
  wireFilters($("#pp-f", view), f, load);
  await load();
}
