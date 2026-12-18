// App shell: theme bridge, sidebar, top bar, sync "now playing" bar, routes, shortcuts.

import { html, raw, icon, invoke, listen, route, render, go, $, $$, store, loadSprite, loadCategories, fmtNum, fmtCompact, ago, esc, parseHash, toast } from "./core.js";
import { cover, gradient } from "./ui.js";
import { home } from "./views/home.js";
import { list, browse, category, search, library } from "./views/lists.js";
import { productsHub, productPage } from "./views/products.js";
import { initAsk, toggleAsk } from "./chat.js";
import { learnHome, learnPack, learnSkill, learnH1Detail, learnRagDetail, learnHandbook, learnPlatform, learnTool } from "./views/learn.js";
import { vuln } from "./views/vuln.js";
import { settings } from "./views/settings.js";
import { arena } from "./views/arena.js";

// ---------------------------------------------------------------- theme (follows the desktop)
let themeSig = "";
async function applyTheme() {
  const t = await invoke("desktop_theme").catch(() => null);
  if (!t) return;
  const sig = JSON.stringify(t);
  if (sig === themeSig) return;
  themeSig = sig;
  const l = t.latto || {};
  const set = (k, v) => v && document.documentElement.style.setProperty(k, v);
  set("--void", l.island || t.crust);
  set("--bg", l.bar || t.mantle);
  set("--panel", l.popover || t.base);
  set("--panel-2", l.surface || t.surface0);
  set("--raised", l.button || t.surface0);
  set("--raised-2", l.surfaceRaised || t.surface1);
  set("--chip", l.chip);
  set("--popover", l.popover);
  set("--text", l.text || t.text);
  set("--text-2", l.textSecondary || t.subtext0);
  set("--text-3", l.textTertiary || t.overlay0);
  set("--accent", l.accent || t.accent);
  set("--accent-2", t.accent2);
  set("--on-accent", t.onAccent);
  set("--red", l.red || t.red);
  set("--green", l.green || t.green);
  set("--yellow", l.yellow || t.yellow);
}

// ---------------------------------------------------------------- shell
function shell() {
  document.body.insertAdjacentHTML("beforeend", String(html`
  <div class="app">
    <aside class="side">
      <div class="panel">
        <div class="brand"><div class="logo">${icon("lucide:shield-half", "l")}</div><div><b>CVEDeck</b><small>离线漏洞情报库</small></div><button class="rail-toggle" id="rail-toggle" title="收起侧边栏">${icon("lucide:panel-left-close")}</button></div>
        <nav class="nav" id="nav">
          <a href="#/home" data-r="/home" data-tip="首页">${icon("lucide:house")}<span>首页</span></a>
          <a href="#/search" data-r="/search" data-tip="检索">${icon("lucide:search")}<span>检索</span></a>
          <a href="#/browse" data-r="/browse" data-tip="分类总览">${icon("lucide:layout-grid")}<span>分类总览</span><span class="count" id="n-cats"></span></a>
          <a href="#/products" data-r="/products" data-tip="产品与版本">${icon("lucide:boxes")}<span>产品与版本</span></a>
          <a href="#/learn" data-r="/learn" data-tip="实战武库">${icon("lucide:book-open")}<span>实战武库</span></a>
          <a href="#/arena" data-r="/arena" data-tip="演练控制台">${icon("lucide:swords")}<span>演练控制台</span></a>
          <a href="#/library" data-r="/library" data-tip="我的收藏">${icon("lucide:library-big")}<span>我的收藏</span></a>
          <a href="#/settings" data-r="/settings" data-tip="偏好设置">${icon("lucide:settings-2")}<span>偏好设置</span></a>
        </nav>
      </div>
      <div class="panel lib">
        <div class="lib-head"><span>快捷入口</span>${icon("lucide:pin")}</div>
        <div class="lib-tabs" id="lib-tabs">
          <button class="pill on" data-g="pinned">领域</button><button class="pill" data-g="class">漏洞类</button><button class="pill" data-g="lang">语言</button><button class="pill" data-g="saved">收藏</button>
        </div>
        <div class="lib-list" id="lib-list"></div>
      </div>
    </aside>
    <main class="main"><div class="scroller" id="scroller">
      <div class="topbar" id="topbar">
        <button class="round" id="back" title="后退 (Alt+←)">${icon("lucide:chevron-left")}</button>
        <button class="round" id="fwd" title="前进 (Alt+→)">${icon("lucide:chevron-right")}</button>
        <label class="search-box">${icon("lucide:search")}<input id="search" placeholder="搜索 CVE 编号、产品、厂商、漏洞类型或语言…" autocomplete="off" spellcheck="false"><kbd>/</kbd></label>
        <span class="grow"></span>
        <button class="top-chip" id="top-sync" title="立即增量同步">${icon("lucide:refresh-cw", "s")}<span>同步</span></button>
        <button class="top-chip ask-btn" id="top-ask" title="向 CVEDeck 提问 (Ctrl+J)">${icon("lucide:sparkles", "s")}<span>问 AI</span></button>
      </div>
      <div id="view" class="view"></div>
    </div></main>
    <footer class="bar" id="bar">
      <div class="bar-normal">
        <div class="now"><div class="art" id="b-art">${icon("lucide:database")}</div><div style="min-width:0"><b id="b-t">CVEDeck</b><span id="b-s">本地漏洞库</span></div></div>
        <div class="mid">
          <div class="ctrl"><button class="sm" id="b-full" title="全量重建数据库">${icon("lucide:database-zap")}</button>
            <button class="main-b" id="b-go" title="立即增量同步">${icon("lucide:refresh-cw")}</button>
            <button class="sm" id="b-stop" title="中止同步">${icon("lucide:square")}</button></div>
          <div class="prog"><span id="b-l"></span><div class="tr" id="b-tr"><i style="width:0%"></i></div><span id="b-r"></span></div>
        </div>
        <div class="right" id="b-stats"></div>
      </div>
      <div class="bar-arena">
        <div class="now"><div class="art" id="ba-art">${icon("lucide:swords")}</div><div style="min-width:0"><b id="ba-t">演练控制台 · 休眠待命</b><span id="ba-s">0 MB 零常驻内存 · 等待运行时检测</span></div></div>
        <div class="mid">
          <div class="ctrl">
            <button class="sm" id="ba-step" title="单步推演" disabled>${icon("lucide:play")}</button>
            <button class="sm" id="ba-pause" title="暂停自动推演" disabled>${icon("lucide:pause")}</button>
            <button class="main-b" id="ba-power" title="一键休眠释内存" disabled>${icon("lucide:power")}</button>
            <button class="sm" id="ba-cfg" title="前往偏好设置">${icon("lucide:sliders-horizontal")}</button>
          </div>
          <div class="bar-arena-sub">
            <div class="bar-arena-pill"><span class="bar-arena-dot" id="ba-dot"></span><span id="ba-mode">休眠待命 · 0 MB</span></div>
            <div class="bar-arena-meter" title="网关警戒评分">
              <span>警戒</span>
              <div class="tr"><i id="ba-alert-fill" style="width:0%"></i></div>
              <span id="ba-alert-val">0%</span>
            </div>
          </div>
        </div>
        <div class="right">
          <div class="stat"><b id="ba-docker">未检测</b><span>容器引擎</span></div>
          <div class="stat"><b id="ba-gw">休眠</b><span>网关端口</span></div>
          <div class="stat"><b id="ba-range">未检测</b><span>本地靶场</span></div>
        </div>
      </div>
    </footer>
  </div>`));
}

// ---------------------------------------------------------------- sidebar library
const PINNED = ["pwn", "web", "crypto", "reverse", "forensics", "osint", "active-directory", "linux-privesc", "windows-privesc", "kernel", "cloud", "containers", "mobile-android", "ai-ml", "hardware-iot", "blockchain", "stego", "misc"];
let libGroup = "pinned";
async function renderLib() {
  const el = $("#lib-list");
  if (libGroup === "saved") {
    const lib = await invoke("library");
    el.innerHTML = lib.saved.length ? lib.saved.map((c) => String(html`<div class="lib-item" data-id="${c.id}"><div class="thumb">${cover(c)}</div><div class="t"><b>${c.title}</b><span class="mono">${c.id}</span></div></div>`)).join("")
      : String(html`<div class="faint" style="padding:12px;font-size:13px">收藏的漏洞会显示在这里。</div>`);
    return;
  }
  let cats = libGroup === "pinned" ? PINNED.map((s) => store.catMap.get(s)).filter(Boolean) : store.cats.filter((c) => c.group === libGroup).sort((a, b) => b.count - a.count);
  if (libGroup === "pinned") {
    const extra = store.cats.filter((c) => c.group === "domain" && !PINNED.includes(c.slug)).sort((a, b) => b.count - a.count);
    cats = [...cats, ...extra];
  }
  const cur = parseHash().path;
  el.innerHTML = cats.map((k) => String(html`<div class="lib-item ${cur === "/c/" + k.slug ? "on" : ""}" data-cat="${k.slug}">
    <div class="thumb" style="background:${gradient(k.hue)};display:grid;place-items:center;color:#fff">${icon(k.icon)}</div>
    <div class="t"><b>${k.name}</b><span>${fmtNum(k.count)} 个漏洞${k.kev ? ` · ${fmtNum(k.kev)} 在野利用` : ""}</span></div></div>`)).join("");
}

// ---------------------------------------------------------------- sync bar
let lastStats = null;
async function refreshStats() {
  lastStats = await invoke("stats").catch(() => null);
  if (!lastStats) return;
  store.stats = lastStats;
  $("#b-stats").innerHTML = String(html`
    <div class="stat"><b>${fmtCompact(lastStats.total)}</b><span>收录漏洞</span></div>
    <div class="stat"><b style="color:var(--red)">${fmtCompact(lastStats.kev)}</b><span>在野利用</span></div>
    <div class="stat"><b>${fmtCompact(lastStats.with_exploit)}</b><span>公开 EXP</span></div>`);
  if (!syncRunning) {
    $("#b-t").textContent = lastStats.total ? "本地库已就绪" : "本地库为空";
    $("#b-s").textContent = lastStats.last_sync ? `上次同步：${ago(lastStats.last_sync)} · 最新收录 ${lastStats.newest?.slice(0, 10) || "—"}` : "点击右侧按钮启动首次同步，构建离线漏洞库";
  }
}
let syncRunning = false;
function onSync(s) {
  syncRunning = s.running;
  document.dispatchEvent(new CustomEvent("sync-status", { detail: s }));
  const art = $("#b-art");
  art.classList.toggle("spin", s.running);
  art.innerHTML = String(icon(s.running ? "lucide:loader-circle" : s.errors?.length ? "lucide:triangle-alert" : "lucide:database"));
  const tr = $("#b-tr");
  if (s.running) {
    $("#b-t").textContent = `正在同步 · ${s.stage}`;
    $("#b-s").textContent = s.detail || "…";
    $("#b-l").textContent = `${s.step}/${s.steps}`;
    $("#b-r").textContent = s.frac >= 0 ? Math.round(s.frac * 100) + "%" : "";
    tr.classList.toggle("ind", !(s.frac >= 0));
    $("i", tr).style.width = (s.frac >= 0 ? s.frac * 100 : 30) + "%";
  } else {
    tr.classList.remove("ind");
    $("i", tr).style.width = s.finished ? "100%" : "0%";
    $("#b-l").textContent = "";
    $("#b-r").textContent = "";
    if (s.finished) {
      $("#b-t").textContent = s.errors?.length ? "同步完成（含警告）" : "同步完成";
      $("#b-s").textContent = s.errors?.length ? s.errors.join(" · ") : (s.log || []).slice(-1)[0] || "";
      $("#b-s").title = [...(s.log || []), ...(s.errors || [])].join("\n");
    }
  }
  $("#b-go").disabled = s.running;
  $("#top-sync").innerHTML = String(s.running ? html`<span class="loader" style="width:13px;height:13px"></span><span>${s.stage}</span>` : html`${icon("lucide:refresh-cw", "s")}<span>同步</span>`);
}

// ---------------------------------------------------------------- boot
async function boot() {
  await loadSprite();
  await applyTheme();
  setInterval(() => { if (!document.hidden) applyTheme(); }, 15000);
  shell();
  await Promise.all([
    loadCategories().catch(() => {}),
    invoke("get_settings").then((s) => { store.settings = s; }).catch(() => {}),
  ]);
  $("#n-cats").textContent = store.cats.length || "";

  route(/^\/home$/, home);
  route(/^\/browse$/, browse);
  route(/^\/products$/, productsHub);
  route(/^\/learn$/, learnHome);
  route(/^\/learn\/pack\/(.+)$/, learnPack);
  route(/^\/learn\/skill\/(.+)$/, learnSkill);
  route(/^\/learn\/h1\/(.+)$/, learnH1Detail);
  route(/^\/learn\/rag\/(.+)$/, learnRagDetail);
  route(/^\/learn\/handbook$/, learnHandbook);
  route(/^\/learn\/p\/(.+)$/, learnPlatform);
  route(/^\/learn\/t\/(.+)$/, learnTool);
  route(/^\/arena$/, arena);
  route(/^\/p\/([^/]+)\/([^/]+)$/, productPage);
  route(/^\/c\/(.+)$/, category);
  route(/^\/v\/(.+)$/, vuln);
  route(/^\/search$/, search);
  route(/^\/list$/, list);
  route(/^\/library$/, library);
  route(/^\/settings$/, settings);

  // nav highlight + rail collapse + dual bar
  let userCollapsed = false;
  const setRail = (collapsed) => {
    $(".app").classList.toggle("rail-collapsed", collapsed);
    const btn = $("#rail-toggle");
    if (btn) {
      btn.innerHTML = String(icon(collapsed ? "lucide:panel-left-open" : "lucide:panel-left-close"));
      btn.title = collapsed ? "展开侧边栏" : "收起侧边栏";
    }
  };
  $("#rail-toggle").onclick = () => {
    userCollapsed = !$(".app").classList.contains("rail-collapsed");
    setRail(userCollapsed);
  };
  $("#ba-cfg").onclick = () => go("/settings");
  let arenaEnv = {};
  let arenaState = null;
  let arenaHibernating = false;
  function syncArenaBar() {
    const env = arenaEnv || {};
    const st = arenaState || null;
    const sess = st?.session || st;
    const sessionActive = Boolean(sess && (sess.status === "active" || st?.active || st?.session_id));
    const alive = Boolean(env.gateway_alive || Number(env.memory_usage_mb) > 0 || sessionActive);
    const mem = env.memory_usage_mb ?? 0;
    const curStep = st?.min_iter_progress?.current ?? st?.steps?.length ?? 0;
    const floorStep = st?.min_iter_progress?.floor ?? 8;
    const verifiedCount = Array.isArray(st?.verified_findings) ? st.verified_findings.length : 0;

    const MODE_ZH = { standby: "休眠待命", semi: "半自动审批", guided: "单步引导", auto: "连续推进", live: "运行中", cloud_tunnel: "云端隧道" };
    const modeKey = String(sess?.mode || env.mode || "standby").toLowerCase();
    const modeText = MODE_ZH[modeKey] || modeKey;

    $("#ba-t").textContent = sessionActive
      ? `演练控制台 · ${sess?.target_id || "会话进行中"}`
      : env.gateway_alive
        ? "演练控制台 · 网关在线"
        : "演练控制台 · 休眠待命";
    $("#ba-s").textContent = alive
      ? `内存 ${mem} MB · 步数 ${curStep}/${floorStep} · 已验证发现 ${verifiedCount}`
      : `${modeText} · 0 MB 零常驻内存`;

    $("#ba-dot").classList.toggle("on", Boolean(env.gateway_alive || sessionActive));
    $("#ba-mode").textContent = `${modeText} · ${mem} MB`;

    const score = Math.max(0, Math.min(100, Number(st?.telemetry?.alert_score ?? 0)));
    const fill = $("#ba-alert-fill");
    fill.style.width = `${score}%`;
    fill.classList.toggle("mid", score >= 40 && score < 75);
    fill.classList.toggle("high", score >= 75);
    $("#ba-alert-val").textContent = `${Math.round(score)}%`;

    $("#ba-docker").textContent = env.docker_running ? "运行中" : env.docker_installed ? "未启动" : "未安装";
    $("#ba-gw").textContent = env.gateway_alive && env.gateway_port
      ? `:${env.gateway_port}`
      : env.gateway_port
        ? `:${env.gateway_port} 休眠`
        : "休眠";
    $("#ba-range").textContent = env.cyberrange_exists ? "已就绪" : "未挂载";

    $("#ba-step").disabled = !sessionActive;
    $("#ba-pause").disabled = !sessionActive;
    const powerBtn = $("#ba-power");
    powerBtn.disabled = !alive || arenaHibernating;
    powerBtn.classList.toggle("danger-ready", alive && !arenaHibernating);
    powerBtn.title = alive ? "一键休眠释内存" : "当前已处于 0 MB 休眠待命";
  }
  document.addEventListener("arena-env", (e) => {
    arenaEnv = e.detail || {};
    syncArenaBar();
  });
  document.addEventListener("arena-state", (e) => {
    const d = e.detail || {};
    if (d.env) arenaEnv = d.env;
    if ("state" in d) arenaState = d.state;
    syncArenaBar();
  });
  $("#ba-step").onclick = () => {
    document.dispatchEvent(new CustomEvent("arena-cmd", { detail: { action: "step" } }));
  };
  $("#ba-pause").onclick = async () => {
    try {
      await invoke("arena_pause_auto");
      toast("已暂停自动推演");
      document.dispatchEvent(new CustomEvent("arena-cmd", { detail: { action: "pause" } }));
    } catch (err) {
      toast("暂停失败：" + String(err));
    }
  };
  $("#ba-power").onclick = async () => {
    if (arenaHibernating) return;
    arenaHibernating = true;
    const powerBtn = $("#ba-power");
    const art = $("#ba-art");
    powerBtn.innerHTML = String(icon("lucide:loader-circle"));
    art.classList.add("spin");
    syncArenaBar();
    try {
      await invoke("arena_hibernate_sandbox", { shutdownWsl: false });
      toast("沙箱已休眠，内存已释放");
      arenaState = null;
      document.dispatchEvent(new CustomEvent("arena-cmd", { detail: { action: "hibernated" } }));
    } catch (err) {
      toast("休眠操作提示：" + String(err));
    } finally {
      arenaHibernating = false;
      art.classList.remove("spin");
      powerBtn.innerHTML = String(icon("lucide:power"));
      syncArenaBar();
    }
  };
  document.addEventListener("routed", (e) => {
    const p = e.detail.path;
    const isArena = p === "/arena";
    $("#bar").classList.toggle("arena-mode", isArena);
    setRail(userCollapsed);
    $$("#nav a").forEach((a) => a.classList.toggle("on", p === a.dataset.r || (a.dataset.r === "/browse" && p.startsWith("/c/")) || (a.dataset.r === "/products" && p.startsWith("/p/")) || (a.dataset.r === "/learn" && p.startsWith("/learn"))));
    $$("#lib-list .lib-item[data-cat]").forEach((x) => x.classList.toggle("on", p === "/c/" + x.dataset.cat));
  });
  const sc = $("#scroller");
  sc.addEventListener("scroll", () => $("#topbar").classList.toggle("solid", sc.scrollTop > 40), { passive: true });
  $("#back").onclick = () => history.back();
  $("#fwd").onclick = () => history.forward();

  // search
  const input = $("#search");
  let st;
  input.addEventListener("input", () => {
    clearTimeout(st);
    st = setTimeout(() => {
      const q = input.value.trim();
      const target = "/search" + (q ? "?q=" + encodeURIComponent(q) : "");
      if (parseHash().path === "/search") history.replaceState(null, "", "#" + target), render();
      else go(target);
    }, 220);
  });
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      const q = input.value.trim().toUpperCase();
      if (/^(CVE|GHSA)-/.test(q)) go("/v/" + q);
    }
    if (e.key === "Escape") input.blur();
  });
  document.addEventListener("keydown", (e) => {
    const typing = /INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName);
    if (e.key === "/" && !typing) { e.preventDefault(); input.focus(); input.select(); }
    if (e.ctrlKey && e.key.toLowerCase() === "k") { e.preventDefault(); input.focus(); input.select(); }
    if (e.altKey && e.key === "ArrowLeft") history.back();
    if (e.altKey && e.key === "ArrowRight") history.forward();
  });

  initAsk();
  $("#top-ask").onclick = () => toggleAsk();

  // sidebar
  $("#lib-tabs").onclick = (e) => {
    const b = e.target.closest("[data-g]");
    if (!b) return;
    libGroup = b.dataset.g;
    $$("#lib-tabs .pill").forEach((p) => p.classList.toggle("on", p === b));
    renderLib();
  };
  $("#lib-list").onclick = (e) => {
    const c = e.target.closest("[data-cat]"); if (c) return go("/c/" + c.dataset.cat);
    const v = e.target.closest("[data-id]"); if (v) return go("/v/" + v.dataset.id);
  };
  document.addEventListener("library-changed", () => libGroup === "saved" && renderLib());
  renderLib();

  // sync
  $("#b-go").onclick = () => invoke("sync_start", { full: false });
  $("#top-sync").onclick = () => invoke("sync_start", { full: false });
  $("#b-full").onclick = () => confirm("确定重新下载完整 NVD 历史与全部情报源？该操作耗时较长，请耐心等待。") && invoke("sync_start", { full: true });
  $("#b-stop").onclick = () => invoke("sync_cancel");
  await listen("sync", (e) => onSync(e.payload));
  await listen("sync-done", async () => {
    await loadCategories().catch(() => {});
    $("#n-cats").textContent = store.cats.length || "";
    await refreshStats();
    renderLib();
    const p = parseHash().path;
    if (p === "/home" || p === "/browse") { sessionStorage.setItem("keep-scroll", "1"); render(); }
  });
  invoke("sync_status").then(onSync).catch(() => {});
  refreshStats();
  setInterval(() => { if (!document.hidden) refreshStats(); }, 60000);

  window.addEventListener("hashchange", render);
  const start = await invoke("startup_route").catch(() => null);
  if (start) {
    const [r, flag] = start.split("|");
    history.replaceState(null, "", "#" + r);
    if (flag === "ask") toggleAsk(true);
  }
  await render();
}

boot();
