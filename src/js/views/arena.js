// 演练控制台：沿用 CVEDeck 原版 Hero + Under-Hero + Actions + Filters + 两栏 .cols 设计语言
// 完整保留 M1~M4 全部能力（0 MB 休眠唤醒、Vulhub 白名单启停、双分级模拟/实战、蓝队热封/AI研判、存证门禁、补丁与双向回归）。

import { html, raw, icon, invoke, $, $$, go, toast, copy, fmtNum } from "../core.js";
import { gradient, sevBadge } from "../ui.js";
import { devoxZh, localizedPack } from "./learn.js";

const TIER_LABELS = {
  simulation: "模拟演练",
  realistic: "真实实战",
};

const MODE_LABELS = {
  semi: "半自动审批",
  guided: "单步引导",
  auto: "连续推进",
};

const POLICY_LABELS = {
  observe: "仅观测",
  auto_reload: "自动热封",
  ai_soc: "AI 研判",
};

const STEP_KIND_LABELS = {
  probe: "普通探测",
  tool: "工具诊断",
  guard_intercept: "守卫熔断拦截",
  soc_ai: "AI 蓝队研判",
  waf: "网关热拦截",
  finding: "存证有效发现",
  provenance_guard: "存证门禁降级",
  flag: "校验码核验",
  patch: "源码与虚拟补丁",
  retest: "双向回归重放",
};

const STEP_PHASE = {
  probe: "recon",
  tool: "recon",
  guard_intercept: "detect",
  soc_ai: "analyze",
  waf: "exploit",
  finding: "defend",
  provenance_guard: "detect",
  flag: "defend",
  patch: "analyze",
  retest: "defend",
};

const RETEST_ZH = {
  FIXED: "已修复通过",
  OVERBLOCKED: "疑似误封正常流量",
  STILL_VULNERABLE: "仍可复现",
  FAILED: "重放未通过",
};

const LAB_TITLE_ZH = {
  "lab-01": "第 1 关 · 登录输入校验与数据库报错收敛（SQL 注入）",
  "lab-02": "第 2 关 · 联合查询注入与数据过滤边界（UNION SQLi）",
  "lab-03": "第 3 关 · 对象级越权访问控制（BOLA / IDOR）",
  "lab-04": "第 4 关 · 调试与诊断接口权限暴露",
  "lab-05": "第 5 关 · 公告板存储与反射型跨站脚本（XSS）",
  "lab-06": "第 6 关 · 文件下载路径遍历与目录隔离",
  "lab-07": "第 7 关 · 集成预览服务端请求伪造（SSRF）",
  "lab-08": "第 8 关 · 模板引擎渲染注入（SSTI）",
  "lab-09": "第 9 关 · 状态变更接口跨站请求伪造（CSRF）",
  "lab-10": "第 10 关 · 演示硬编码凭据与敏感配置暴露",
};
const labTitleZh = (id, fallback) => LAB_TITLE_ZH[String(id || "").toLowerCase()] || fallback || id;

function isCveTargetId(id) {
  return /^CVE-\d{4}-\d{4,7}$/i.test(String(id || "").trim());
}

function cveToSlug(id) {
  return String(id || "").trim().toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
}

function isLockedStatus(st) {
  return st === "locked_out" || st === "locked";
}

function normalizeState(res) {
  if (!res || typeof res !== "object") return null;
  const s = res.state && typeof res.state === "object" ? res.state : res;
  if (
    "session" in s ||
    "steps" in s ||
    "pending_action" in s ||
    "session_id" in s ||
    "active" in s ||
    "min_iter_progress" in s ||
    "verified_findings" in s
  ) {
    return s;
  }
  return null;
}

function safeJsonParse(str, fallback = {}) {
  if (!str || !String(str).trim()) return fallback;
  try {
    const v = JSON.parse(str);
    return v && typeof v === "object" ? v : fallback;
  } catch {
    return fallback;
  }
}

function formatHeadersForEdit(headers) {
  if (!headers) return "{}";
  if (typeof headers === "string") return headers;
  try {
    return JSON.stringify(headers, null, 2);
  } catch {
    return "{}";
  }
}

function extractToolList(res) {
  if (Array.isArray(res)) return res;
  if (res && Array.isArray(res.tools)) return res.tools;
  if (res && Array.isArray(res.catalog)) return res.catalog;
  return [
    { id: "http_headers", name: "HTTP 响应头审计", description: "检查安全头、CORS 与服务端指纹" },
    { id: "endpoint_discovery", name: "白名单路径探测", description: "对授权字典进行低频路径枚举" },
    { id: "rate_probe", name: "限流与速率边界探测", description: "验证接口速率限制与 WAF 阈值" },
    { id: "param_boundary_check", name: "参数边界校验", description: "检测输入校验与类型边界响应" },
  ];
}

function alertGauge(score) {
  const s = Math.max(0, Math.min(100, Number(score || 0)));
  const r = 32;
  const c = 2 * Math.PI * r;
  const f = s / 100;
  const color = s >= 75 ? "var(--red)" : s >= 40 ? "var(--yellow)" : "var(--green)";
  return html`<div class="gauge"><svg viewBox="0 0 76 76"><circle cx="38" cy="38" r="${r}" fill="none" stroke="rgba(255,255,255,.08)" stroke-width="7"/>
    <circle cx="38" cy="38" r="${r}" fill="none" stroke="${color}" stroke-width="7" stroke-linecap="round" stroke-dasharray="${c * f} ${c}"/></svg>
    <b>${Math.round(s)}</b></div>`;
}

const ARENA_CACHE = {
  dz: null,
  env: null,
  catalog: null,
  tools: null,
  state: null,
  selectedTarget: "",
  tier: "simulation",
  mode: "semi",
  blueEngine: "observe",
  backend: "local",
};

export async function arena({ view, query, isCurrent }) {
  const queryTarget = (query.get("target") || "").trim();
  const queryAutowake = query.get("autowake") === "1";
  view.className = "view flush";

  const initTools = ARENA_CACHE.tools || extractToolList(null);
  const initCatalog = ARENA_CACHE.catalog || { scenarios: [], vulhub_count: 254, ready: false };
  const initTarget = queryTarget
    ? (isCveTargetId(queryTarget) ? queryTarget.toUpperCase() : queryTarget)
    : (ARENA_CACHE.selectedTarget || initCatalog.scenarios?.[0]?.id || "lab-01");

  const local = {
    dz: ARENA_CACHE.dz,
    env: ARENA_CACHE.env || {
      docker_installed: true,
      docker_running: false,
      cyberrange_exists: true,
      cyberrange_path: "",
      gateway_port: 18080,
      gateway_alive: false,
      mode: "standby",
      memory_usage_mb: 0,
      active_vulhub: { active: false, cve: "", slug: "", route: "", ref: "" },
    },
    catalog: initCatalog,
    tools: initTools,
    state: ARENA_CACHE.state,
    selectedTarget: initTarget,
    tier: ARENA_CACHE.tier || "simulation",
    mode: ARENA_CACHE.mode || "semi",
    blueEngine: ARENA_CACHE.blueEngine || "observe",
    backend: ARENA_CACHE.backend || "local",
    directive: "",
    minIterFloor: 8,
    flagInput: "",
    drawerCollapsed: false,
    drawerTab: "manual",
    cockpitTab: "telemetry",
    wakeNotice: "",
    wakeBusy: false,
    vulhubBusy: false,
    vulhubNotice: "",
    autowakeDone: false,
    cmdBusy: false,
    manualBusy: false,
    manualForm: {
      method: "GET",
      path: isCveTargetId(initTarget) ? `/env/${cveToSlug(initTarget)}/` : "/",
      headers: '{\n  "Accept": "application/json"\n}',
      body: "",
    },
    manualResult: null,
    toolForm: {
      toolId: initTools[0]?.id || initTools[0]?.tool_id || "",
      paramsText: "{}",
      runningTaskId: null,
      busy: false,
      result: null,
      degraded: false,
    },
    patchBusyId: null,
    retestBusyId: null,
    patchCache: new Map(),
    retestCache: new Map(),
    highlightedEvidence: null,
  };

  function syncModuleCache() {
    ARENA_CACHE.dz = local.dz;
    ARENA_CACHE.env = local.env;
    ARENA_CACHE.catalog = local.catalog;
    ARENA_CACHE.tools = local.tools;
    ARENA_CACHE.state = local.state;
    ARENA_CACHE.selectedTarget = local.selectedTarget;
    ARENA_CACHE.tier = local.tier;
    ARENA_CACHE.mode = local.mode;
    ARENA_CACHE.blueEngine = local.blueEngine;
    ARENA_CACHE.backend = local.backend;
  }

  function emitState() {
    syncModuleCache();
    document.dispatchEvent(new CustomEvent("arena-env", { detail: local.env }));
    document.dispatchEvent(new CustomEvent("arena-state", { detail: { env: local.env, state: local.state } }));
  }

  async function refreshAll({ preserveFocus = false } = {}) {
    const [dzRes, envRes, catRes, toolRes, stRes] = await Promise.allSettled([
      devoxZh(),
      invoke("arena_env_check"),
      invoke("arena_catalog"),
      invoke("arena_toolbelt_catalog"),
      invoke("arena_state"),
    ]);
    if (!isCurrent()) return;

    if (dzRes.status === "fulfilled" && dzRes.value) local.dz = dzRes.value;
    if (envRes.status === "fulfilled" && envRes.value) local.env = envRes.value;
    if (catRes.status === "fulfilled" && catRes.value) local.catalog = catRes.value;
    local.tools = extractToolList(toolRes.status === "fulfilled" ? toolRes.value : null);
    if (!local.toolForm.toolId && local.tools.length) {
      local.toolForm.toolId = local.tools[0].id || local.tools[0].tool_id || "";
    }
    if (stRes.status === "fulfilled" && stRes.value) {
      const st = normalizeState(stRes.value);
      if (st) {
        local.state = st;
        const sess = st.session || st;
        if (sess.target_id && !queryTarget) local.selectedTarget = sess.target_id;
        if (sess.tier) local.tier = sess.tier;
        if (sess.mode) local.mode = sess.mode;
        if (sess.blue_engine) local.blueEngine = sess.blue_engine;
        if (sess.backend) local.backend = sess.backend;
      }
    }
    if ((!local.selectedTarget || (!queryTarget && local.selectedTarget === "lab-01")) && Array.isArray(local.catalog.scenarios) && local.catalog.scenarios.length) {
      if (!local.catalog.scenarios.some((s) => s.id === local.selectedTarget)) {
        local.selectedTarget = local.catalog.scenarios[0].id;
      }
    }
    if (isCveTargetId(local.selectedTarget) && (local.manualForm.path === "/" || !local.manualForm.path)) {
      local.manualForm.path = `/env/${cveToSlug(local.selectedTarget)}/`;
    }
    emitState();
    if (preserveFocus && view.contains(document.activeElement) && /INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) {
      return;
    }
    renderView();
  }

  function isSessionActiveState() {
    const st = local.state;
    const sess = st?.session || st;
    if (!sess) return false;
    if (sess.status === "stopped" || sess.status === "hibernated" || sess.status === "idle") return false;
    return Boolean(sess.status === "active" || isLockedStatus(sess.status) || st?.active || st?.session_id);
  }

  function applyCommandResponse(res) {
    if (res && res.env && typeof res.env === "object") {
      local.env = res.env;
    }
    const st = normalizeState(res);
    if (st) {
      local.state = st;
      const sess = st.session || st;
      if (sess.target_id) local.selectedTarget = sess.target_id;
      if (sess.tier) local.tier = sess.tier;
      if (sess.mode) local.mode = sess.mode;
      if (sess.blue_engine) local.blueEngine = sess.blue_engine;
      if (sess.backend) local.backend = sess.backend;
    }
    emitState();
  }

  async function runCommander(autoRun, maxSteps) {
    if (local.cmdBusy) return;
    local.cmdBusy = true;
    renderView();
    try {
      const res = await invoke("arena_commander_step", {
        directive: local.directive.trim(),
        autoRun,
        maxSteps,
        minIterFloor: Number(local.minIterFloor) || 8,
      });
      if (!isCurrent()) return;
      applyCommandResponse(res);
    } catch (err) {
      toast("推演执行提示：" + String(err));
    } finally {
      local.cmdBusy = false;
      if (isCurrent()) renderView();
    }
  }

  async function handleWake(withToolbelt) {
    if (local.wakeBusy) return;
    local.wakeBusy = true;
    local.wakeNotice = "";
    renderView();
    try {
      const res = await invoke("arena_wake_sandbox", { withToolbelt });
      if (!isCurrent()) return;
      if (res && res.env) local.env = res.env;
      if (res && res.ok === false) {
        local.wakeNotice = res.message || "未能唤醒沙箱环境，当前保持待命态。";
      } else {
        toast(res?.message || (withToolbelt ? "沙箱与诊断工具箱已唤醒" : "沙箱网关已唤醒"));
        if (isCveTargetId(local.selectedTarget)) {
          await handleVulhubStart(local.selectedTarget);
          return;
        }
      }
      await refreshAll();
    } catch (err) {
      if (!isCurrent()) return;
      local.wakeNotice = local.backend === "cloud_tunnel"
        ? `未能连接云端隧道 18090：${String(err)}。请确认 SSH 隧道或本地模拟隧道已启动。`
        : `未能唤醒本地容器运行时：${String(err)}。请确认 Docker Desktop 已启动；未启动容器时仍可浏览关卡目录与界面。`;
    } finally {
      local.wakeBusy = false;
      if (isCurrent()) renderView();
    }
  }

  async function handleVulhubStart(cveId) {
    const cleanCve = String(cveId || local.selectedTarget || "").trim().toUpperCase();
    if (!isCveTargetId(cleanCve) || local.vulhubBusy) return;
    local.vulhubBusy = true;
    local.vulhubNotice = "";
    renderView();
    try {
      const startSessRes = await invoke("arena_start_session", {
        targetId: cleanCve,
        mode: local.mode,
        tier: local.tier,
        blueEngine: local.blueEngine,
      });
      applyCommandResponse(startSessRes);
      const res = await invoke("arena_vulhub_start", { cveId: cleanCve, dryRun: false });
      if (!isCurrent()) return;
      applyCommandResponse(res);
      const route = res?.route || `/env/${cveToSlug(cleanCve)}/`;
      local.manualForm.method = "GET";
      local.manualForm.path = route;
      toast(res?.message || `${cleanCve} 靶机已拉起并挂载至 ${route}`);
    } catch (err) {
      if (!isCurrent()) return;
      local.vulhubNotice = String(err);
      toast("拉起 Vulhub 靶机提示：" + String(err));
    } finally {
      local.vulhubBusy = false;
      if (isCurrent()) renderView();
    }
  }

  async function handleVulhubStop() {
    if (local.vulhubBusy) return;
    local.vulhubBusy = true;
    local.vulhubNotice = "";
    renderView();
    try {
      const res = await invoke("arena_vulhub_stop", {});
      if (!isCurrent()) return;
      applyCommandResponse(res);
      toast(res?.message || "Vulhub 靶机容器与路由已销毁回收");
    } catch (err) {
      if (!isCurrent()) return;
      local.vulhubNotice = String(err);
      toast("销毁 Vulhub 靶机失败：" + String(err));
    } finally {
      local.vulhubBusy = false;
      if (isCurrent()) renderView();
    }
  }

  function cleanupListeners() {
    document.removeEventListener("arena-cmd", onArenaCmd);
    document.removeEventListener("routed", onRouteChange);
  }
  function onRouteChange(e) {
    if (e.detail?.path !== "/arena" || !isCurrent()) cleanupListeners();
  }
  function onArenaCmd(e) {
    if (!isCurrent()) {
      cleanupListeners();
      return;
    }
    const act = e.detail?.action;
    if (act === "step") runCommander(false, 1);
    else if (act === "pause") refreshAll();
    else if (act === "hibernated") {
      local.state = null;
      refreshAll();
    }
  }
  document.addEventListener("arena-cmd", onArenaCmd);
  document.addEventListener("routed", onRouteChange);

  function renderVulhubNotice() {
    const av = local.env?.active_vulhub || {};
    const targetIsCve = isCveTargetId(local.selectedTarget);
    if (!targetIsCve && !av.active) return "";

    const dispCve = targetIsCve ? local.selectedTarget.toUpperCase() : (av.cve || "");
    const slug = cveToSlug(dispCve);
    const route = (av.active && av.cve === dispCve && av.route) ? av.route : `/env/${slug}/`;
    const isThisRunning = Boolean(av.active && av.cve && av.cve.toUpperCase() === dispCve);

    return html`
      <div class="box tint" style="--h:hsl(206 65% 48%);margin-bottom:14px">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap">
          <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">
            <span class="phase ${isThisRunning ? "defend" : "recon"}">${isThisRunning ? "Vulhub 运行中" : "Vulhub 白名单靶机"}</span>
            <b class="mono">${dispCve}</b>
            ${av.ref && isThisRunning ? html`<span class="faint mono" style="font-size:12px">${av.ref}</span>` : ""}
            <span class="muted" style="font-size:12.5px">纯内网隔离 · 网关路由 <span class="mono">${route}</span></span>
            ${av.active && av.cve && av.cve.toUpperCase() !== dispCve
              ? html`<span class="faint" style="font-size:12px">（后台运行中：${av.cve}，拉起新靶机将自动替换）</span>`
              : ""}
          </div>
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
            <button type="button" class="btn primary sm" id="ar-vh-start" ${local.vulhubBusy ? "disabled" : ""}>
              ${local.vulhubBusy ? html`<span class="loader" style="width:12px;height:12px"></span>` : icon("lucide:container")}
              ${isThisRunning ? "重新挂载" : `一键唤醒 ${dispCve}`}
            </button>
            ${isThisRunning
              ? html`<button type="button" class="btn sm" id="ar-vh-probe" ${local.manualBusy ? "disabled" : ""}>${icon("lucide:radar")}探测存证</button>`
              : ""}
            ${av.active
              ? html`<button type="button" class="btn danger sm" id="ar-vh-stop" ${local.vulhubBusy ? "disabled" : ""}>${icon("lucide:x")}销毁靶机</button>`
              : ""}
            ${dispCve ? html`<button type="button" class="btn sm" id="ar-vh-back-cve">${icon("lucide:chevron-left")}漏洞详情</button>` : ""}
          </div>
        </div>
        ${local.vulhubNotice ? html`<div class="ar-notice">${icon("lucide:info", "s")}<span>${local.vulhubNotice}</span></div>` : ""}
      </div>
    `;
  }

  function renderLockoutBanner() {
    const sess = local.state?.session || {};
    if (!isLockedStatus(sess.status)) return "";
    const summary = sess.lockout_summary || "累计异常探测遥测已触达 100/100 熔断红线，网关已下发全局 403 熔断规则锁死当前会话。";
    return html`
      <div class="box kev-box" style="margin-bottom:14px">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:8px">
          <h3 style="margin:0">${icon("lucide:shield-alert")}蓝队网关全局熔断锁局（100 / 100）</h3>
          <button type="button" class="btn primary sm" id="ar-lockout-reset">${icon("lucide:refresh-cw")}重置并解除熔断</button>
        </div>
        <p class="desc s" style="margin:0">${summary}</p>
      </div>
    `;
  }

  function renderPendingApproval() {
    const p = local.state?.pending_action;
    if (!p) return "";
    const req = p.request || p;
    const method = req.method || "GET";
    const path = req.path || "/";
    const headersStr = formatHeadersForEdit(req.headers);
    const bodyStr = typeof req.body === "string" ? req.body : req.body ? JSON.stringify(req.body, null, 2) : "";

    return html`
      <div class="box ar-pending">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:10px">
          <h3 style="margin:0;color:var(--yellow)">${icon("lucide:shield-half")}待审批探测动作 · 可在线修订报文</h3>
          <div style="display:flex;align-items:center;gap:8px">
            ${p.rationale ? html`<span class="phase detect">${p.rationale}</span>` : ""}
            <button class="btn primary sm" id="ar-approve-btn">${icon("lucide:check-check")}批准并执行</button>
          </div>
        </div>
        <div class="ar-form-grid">
          <input class="input ar-in-sm" id="ar-pend-method" value="${method}" placeholder="请求方法" />
          <input class="input ar-in-sm" id="ar-pend-path" value="${path}" placeholder="/api/..." />
        </div>
        <div class="ar-form-grid" style="margin-top:8px;grid-template-columns:1fr 1fr">
          <div>
            <div class="eyebrow" style="margin-bottom:4px">请求头 (JSON)</div>
            <textarea class="input ar-ta-sm" id="ar-pend-headers">${headersStr}</textarea>
          </div>
          <div>
            <div class="eyebrow" style="margin-bottom:4px">请求体</div>
            <textarea class="input ar-ta-sm" id="ar-pend-body">${bodyStr}</textarea>
          </div>
        </div>
      </div>
    `;
  }

  function renderStepsTimeline() {
    const steps = Array.isArray(local.state?.steps) ? local.state.steps : [];
    return html`
      <div class="box">
        <h3>${icon("lucide:route")}推演与诊断时间线<span class="right">共 ${steps.length} 步 · 点击存证编号可核验</span></h3>
        ${steps.length
          ? html`<div class="ar-timeline">
              ${steps.map((st, idx) => {
                const kind = st.kind || st.type || "probe";
                const kindLabel = STEP_KIND_LABELS[kind] || kind;
                const ph = STEP_PHASE[kind] || "recon";
                return html`
                  <div class="ar-step kind-${kind}">
                    <div class="ar-step-top">
                      <span class="mono faint" style="font-size:11.5px">#${st.step ?? idx + 1}</span>
                      <span class="phase ${ph}">${kindLabel}</span>
                      <b style="font-size:13px">${st.title || st.action || "诊断动作"}</b>
                      ${st.status_code ? html`<span class="tag mono" style="height:22px;font-size:11px;cursor:default">HTTP ${st.status_code}</span>` : ""}
                      ${st.evidence_id
                        ? html`<button type="button" class="tag mono" style="margin-left:auto;height:22px;font-size:11px;color:var(--accent)" data-ev="${st.evidence_id}" title="点击复制并在右侧存证仓高亮">
                            ${icon("lucide:shield-check", "s")}${st.evidence_id}
                          </button>`
                        : ""}
                    </div>
                    ${st.summary || st.detail || st.reason
                      ? html`<div class="ar-step-desc">${st.summary || st.detail || st.reason}</div>`
                      : ""}
                  </div>
                `;
              })}
            </div>`
          : html`<div class="empty" style="padding:34px 16px">${icon("lucide:terminal")}<b>尚无推演步骤</b>在上方输入诊断方向，点击「单步规划」或「自动推进」即可开始。</div>`}
      </div>
    `;
  }

  function renderDockDrawer() {
    const t = local.drawerTab;
    const vf = Array.isArray(local.state?.verified_findings) ? local.state.verified_findings : [];
    const uh = Array.isArray(local.state?.unverified_hypotheses) ? local.state.unverified_hypotheses : [];

    return html`
      <div class="box" style="padding:14px 18px">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;${local.drawerCollapsed ? "" : "margin-bottom:14px"}">
          <div class="pills">
            <a class="${t === "manual" ? "on" : ""}" href="javascript:void 0" data-dtab="manual">${icon("lucide:terminal", "s")}手动请求台</a>
            <a class="${t === "toolbelt" ? "on" : ""}" href="javascript:void 0" data-dtab="toolbelt">${icon("lucide:wrench", "s")}诊断工具箱</a>
            <a class="${t === "patch" ? "on" : ""}" href="javascript:void 0" data-dtab="patch">${icon("lucide:file-code", "s")}补丁与回归<span class="n">${vf.length}</span></a>
          </div>
          <button type="button" class="btn sm" id="ar-drawer-toggle">${local.drawerCollapsed ? "展开工作台" : "收起"}</button>
        </div>
        ${local.drawerCollapsed ? "" : html`<div>
          ${t === "manual" ? renderManualTab() : t === "toolbelt" ? renderToolbeltTab() : renderPatchTab(vf, uh)}
        </div>`}
      </div>
    `;
  }

  function renderManualTab() {
    const m = local.manualForm;
    const r = local.manualResult;
    return html`
      <div style="display:flex;flex-direction:column;gap:10px">
        <div style="display:flex;gap:8px;align-items:center">
          <select class="input ar-in-sm" id="ar-man-method" style="width:105px">
            ${["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"].map((op) => html`<option value="${op}" ${m.method === op ? "selected" : ""}>${op}</option>`)}
          </select>
          <input class="input ar-in-sm" id="ar-man-path" value="${m.path}" placeholder="/api/v1/..." />
          <button class="btn primary sm" id="ar-man-send" ${local.manualBusy ? "disabled" : ""}>
            ${local.manualBusy ? html`<span class="loader" style="width:12px;height:12px"></span>` : icon("lucide:play")}发送探测
          </button>
        </div>
        <div class="ar-form-grid" style="grid-template-columns:1fr 1fr">
          <div>
            <div class="eyebrow" style="margin-bottom:4px">请求头 (JSON)</div>
            <textarea class="input ar-ta-sm" id="ar-man-headers">${m.headers}</textarea>
          </div>
          <div>
            <div class="eyebrow" style="margin-bottom:4px">请求体</div>
            <textarea class="input ar-ta-sm" id="ar-man-body">${m.body}</textarea>
          </div>
        </div>
        ${r
          ? r.error
            ? html`<div class="ar-notice">${icon("lucide:info", "s")}<span>${r.error}</span></div>`
            : html`<div class="ar-step">
                <div class="ar-step-top">
                  <span class="phase defend">HTTP ${r.status ?? r.status_code ?? 200}</span>
                  <span class="faint mono" style="font-size:12px">${r.elapsed_ms ?? r.duration_ms ?? 0} ms</span>
                  ${r.evidence_id ? html`<button type="button" class="tag mono" style="margin-left:auto;height:22px;font-size:11px" data-ev="${r.evidence_id}">${icon("lucide:shield-check", "s")}${r.evidence_id}</button>` : ""}
                </div>
                ${r.sha256 ? html`<div class="faint mono" style="font-size:11px;word-break:break-all">SHA-256：${r.sha256}</div>` : ""}
                ${r.body_preview || r.body || r.preview ? html`<pre class="ar-diff">${String(r.body_preview || r.body || r.preview).slice(0, 1200)}</pre>` : ""}
              </div>`
          : ""}
      </div>
    `;
  }

  function renderToolbeltTab() {
    const tf = local.toolForm;
    const curTool = local.tools.find((x) => (x.id || x.tool_id) === tf.toolId) || local.tools[0];
    return html`
      <div style="display:flex;flex-direction:column;gap:10px">
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
          <select class="input ar-in-sm" id="ar-tb-select" style="flex:1;min-width:220px">
            ${local.tools.map((tl) => {
              const id = tl.id || tl.tool_id;
              return html`<option value="${id}" ${id === tf.toolId ? "selected" : ""}>${tl.name || id}（${id}）</option>`;
            })}
          </select>
          <button class="btn primary sm" id="ar-tb-run" ${tf.busy ? "disabled" : ""}>
            ${tf.busy ? html`<span class="loader" style="width:12px;height:12px"></span>` : icon("lucide:play")}运行工具
          </button>
          ${tf.busy || tf.runningTaskId
            ? html`<button class="btn danger sm" id="ar-tb-stop">${icon("lucide:square")}停止${tf.runningTaskId && tf.runningTaskId !== "*" ? `（${tf.runningTaskId}）` : ""}</button>`
            : ""}
        </div>
        ${curTool?.description ? html`<div class="muted" style="font-size:12.5px">${curTool.description}</div>` : ""}
        <div>
          <div class="eyebrow" style="margin-bottom:4px">参数配置 (JSON)</div>
          <textarea class="input ar-ta-sm" id="ar-tb-params" style="min-height:54px">${tf.paramsText}</textarea>
        </div>
        ${tf.degraded ? html`<div class="ar-notice">${icon("lucide:triangle-alert", "s")}<span>触发限流保护，已切换至自动降速模式</span></div>` : ""}
        ${tf.result
          ? html`<pre class="ar-diff">${typeof tf.result === "string" ? tf.result : JSON.stringify(tf.result, null, 2)}</pre>`
          : ""}
      </div>
    `;
  }

  function renderPatchTab(vf, uh) {
    return html`
      <div style="display:flex;flex-direction:column;gap:14px">
        <div>
          <div class="group-h" style="margin:0 0 8px;font-size:14px">${icon("lucide:badge-check")}已验证发现<span class="n">${vf.length}</span></div>
          ${vf.length
            ? html`<div class="xl">${vf.map((f) => {
                const fid = f.id || f.finding_id;
                const cachedPatch = local.patchCache.get(fid);
                const cachedRetest = local.retestCache.get(fid);
                const diffText = cachedPatch?.diff || cachedPatch?.patch_diff || f.patch_diff || "";
                const retestStatus = cachedRetest?.status || cachedRetest?.retest_status || f.retest_status || "";
                const retestSha = cachedRetest?.retest_sha256 || f.retest_sha256 || "";
                const baseCode = Number(cachedRetest?.baseline_status_code ?? cachedPatch?.baseline_status_code ?? f.baseline_status_code ?? 0);
                const baseEid = cachedRetest?.baseline_evidence_id || cachedPatch?.baseline_evidence_id || f.baseline_evidence_id || "";
                const baseOk = baseCode > 0 && baseCode !== 403 && baseCode < 500;
                const sev = String(f.severity || "HIGH").toUpperCase();

                return html`
                  <div class="ar-step">
                    <div class="ar-step-top">
                      ${sevBadge(sev, null)}
                      <b style="font-size:13.5px">${f.title || fid}</b>
                      ${f.evidence_id ? html`<button type="button" class="tag mono" style="margin-left:auto;height:22px;font-size:11px" data-ev="${f.evidence_id}">${icon("lucide:shield-check", "s")}${f.evidence_id}</button>` : ""}
                    </div>
                    ${f.summary || f.endpoint ? html`<div class="muted mono" style="font-size:12px">${f.endpoint || ""} ${f.summary || ""}</div>` : ""}
                    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-top:4px">
                      <button type="button" class="btn sm" data-patch="${fid}" ${local.patchBusyId === fid ? "disabled" : ""}>
                        ${local.patchBusyId === fid ? html`<span class="loader" style="width:12px;height:12px"></span>` : icon("lucide:file-code")}生成并热加载补丁
                      </button>
                      <button type="button" class="btn primary sm" data-retest="${fid}" ${local.retestBusyId === fid ? "disabled" : ""}>
                        ${local.retestBusyId === fid ? html`<span class="loader" style="width:12px;height:12px"></span>` : icon("lucide:refresh-cw")}双向回归重放
                      </button>
                      ${retestStatus && retestStatus !== "UNTESTED"
                        ? html`<span class="phase ${retestStatus === "FIXED" ? "defend" : retestStatus === "OVERBLOCKED" ? "detect" : "exploit"}">${RETEST_ZH[retestStatus] || retestStatus}</span>`
                        : ""}
                      ${baseCode > 0
                        ? html`<span class="phase ${baseOk ? "defend" : "exploit"}" title="正常业务基线验证（存证 ${baseEid || "—"}）">基线 HTTP ${baseCode} ${baseOk ? "正常放行" : "误封"}</span>`
                        : ""}
                      ${retestSha ? html`<span class="faint mono" style="font-size:11px">重放指纹 ${String(retestSha).slice(0, 14)}…</span>` : ""}
                    </div>
                    ${diffText ? html`<pre class="ar-diff">${diffText}</pre>` : ""}
                  </div>
                `;
              })}</div>`
            : html`<div class="muted" style="font-size:13px">暂无已验证发现。只有经过真实网关存证核验的结果才会进入此列表。</div>`}
        </div>

        <div>
          <div class="group-h" style="margin:0 0 8px;font-size:14px">${icon("lucide:triangle-alert")}门禁降级假设<span class="n">${uh.length}</span></div>
          ${uh.length
            ? html`<div class="xl">${uh.map((h) => html`
                <div class="ar-step">
                  <div class="ar-step-top">
                    <span class="phase detect">未证实</span>
                    <b style="font-size:13px">${h.title || h.id || "未证实假设"}</b>
                  </div>
                  <div class="muted" style="font-size:12.5px">降级原因：${h.downgrade_reason || "缺少真实网关存证编号，禁止标记为有效漏洞"}</div>
                </div>
              `)}</div>`
            : html`<div class="muted" style="font-size:12.5px">当前无被门禁降级的假设。</div>`}
        </div>
      </div>
    `;
  }

  function renderCockpit() {
    const ct = local.cockpitTab;
    const st = local.state || {};
    const tel = st.telemetry || {};
    const alertScore = Math.max(0, Math.min(100, Number(tel.alert_score ?? 0)));
    const wafRules = Array.isArray(tel.active_rules)
      ? tel.active_rules
      : Array.isArray(tel.waf_rules)
        ? tel.waf_rules
        : Array.isArray(st.waf_rules)
          ? st.waf_rules
          : [];
    const wafActive = tel.waf_rules_active ?? st.waf_rules_active ?? wafRules.length;
    const socReviews = Array.isArray(tel.soc_reviews) ? tel.soc_reviews : [];
    const bufferStage = Number(tel.buffer_stage || 0);
    const events = Array.isArray(tel.events) ? tel.events : [];
    const lanes = st.lanes || {};
    const assets = Array.isArray(lanes.assets) ? lanes.assets : [];
    const pending = Array.isArray(lanes.pending) ? lanes.pending : [];
    const blocked = Array.isArray(lanes.blocked) ? lanes.blocked : [];
    const vault = Array.isArray(st.evidence_vault) ? st.evidence_vault : [];
    const tips = Array.isArray(st.devox_tips) ? st.devox_tips : [];
    const isBlackboxMasked = Boolean(st.session?.blackbox_masked || (local.tier === "realistic" && !isLockedStatus(st.session?.status) && !st.session?.token_verified));

    const renderLaneItem = (item) => {
      if (typeof item === "string") return html`<div class="ar-lane-item"><span>${item}</span></div>`;
      const main = item?.label || item?.path || item?.endpoint || item?.id || "";
      const meta = item?.meta || "";
      return html`<div class="ar-lane-item"><span>${main}</span>${meta ? html`<span class="faint">${meta}</span>` : ""}</div>`;
    };

    const resolveTipTitle = (tp) => {
      if (tp.pack_id && local.dz?.packs?.[tp.pack_id]) return local.dz.packs[tp.pack_id].title;
      if (tp.id && local.dz?.packs?.[tp.id]) return local.dz.packs[tp.id].title;
      return tp.title || tp.name || "排查专题";
    };
    const resolveTipRoute = (tp) => {
      if (tp.pack_id) return `/learn/pack/${encodeURIComponent(tp.pack_id)}`;
      if (tp.id && local.dz?.packs?.[tp.id]) return `/learn/pack/${encodeURIComponent(tp.id)}`;
      return tp.route || (tp.slug ? `/learn/t/${tp.slug}` : "/learn");
    };

    return html`
      <div class="pills" style="margin-bottom:14px">
        <a class="${ct === "telemetry" ? "on" : ""}" href="javascript:void 0" data-ctab="telemetry">${icon("lucide:activity", "s")}网关遥测</a>
        <a class="${ct === "lanes" ? "on" : ""}" href="javascript:void 0" data-ctab="lanes">${icon("lucide:layers", "s")}泳道与存证</a>
        <a class="${ct === "tips" ? "on" : ""}" href="javascript:void 0" data-ctab="tips">${icon("lucide:lightbulb", "s")}知识锦囊</a>
      </div>

      ${ct === "telemetry"
        ? html`
            <div class="box">
              <h3>${icon("lucide:radar")}网关警戒评分<span class="right">热规则 ${wafActive} 条</span></h3>
              <div class="metric">
                ${alertGauge(alertScore)}
                <div>
                  <div class="lbl">${local.tier === "realistic" ? "实战防线模式" : "模拟教学模式"}</div>
                  <div class="val">${Math.round(alertScore)} / 100</div>
                  <div class="sub">${local.tier === "realistic" ? "满 100 分触发全局熔断锁局" : `三段缓冲进度 ${bufferStage}/3`}</div>
                </div>
              </div>
              ${wafRules.length
                ? html`<div class="ar-lane-list" style="margin-top:12px">
                    ${wafRules.map((r) => html`<div class="ar-lane-item"><span>${typeof r === "string" ? r : r.preview || r.name || r.filename || r.pattern || r.id || ""}</span></div>`)}
                  </div>`
                : ""}
            </div>
            ${socReviews.length || local.blueEngine === "ai_soc"
              ? html`<div class="box">
                  <h3>${icon("lucide:brain-circuit")}AI 蓝队 SOC 增量研判<span class="right">${socReviews.length} 次</span></h3>
                  ${socReviews.length
                    ? html`<div style="display:flex;flex-direction:column;gap:8px">
                        ${socReviews.slice().reverse().map((rv) => html`
                          <div class="ar-step">
                            <div class="ar-step-top">
                              <span class="phase analyze">第 ${rv.tier || 1} 阶 · ${rv.verdict || "研判"}</span>
                              <span class="faint mono" style="font-size:11px">${rv.rule_filename || rv.provider || ""}</span>
                            </div>
                            <div class="ar-step-desc" style="color:var(--text)">${rv.commentary || ""}</div>
                          </div>
                        `)}
                      </div>`
                    : html`<p class="desc s" style="margin:0">已开启 AI 研判：警戒值越过 30 / 65 阈值时将自动分析增量日志并下发针对性拦截规则。</p>`}
                </div>`
              : ""}
            <div class="box">
              <h3>${icon("lucide:terminal")}实时遥测日志<span class="right">${events.length} 条</span></h3>
              ${events.length
                ? html`<div class="ar-log-stream">
                    ${events.slice(-40).reverse().map((ev) => html`
                      <div class="ar-log-row">
                        <div style="display:flex;justify-content:space-between;gap:8px;color:var(--text-3)">
                          <span>${ev.kind || ev.level || "事件"}</span>
                          <span>${ev.ts || ev.timestamp || ""}</span>
                        </div>
                        <div style="color:var(--text)">${ev.summary || ev.msg || ev.message || ev.path || JSON.stringify(ev)}</div>
                      </div>
                    `)}
                  </div>`
                : html`<p class="desc s" style="margin:0">等待网关遥测事件流入…</p>`}
            </div>
          `
        : ct === "lanes"
          ? html`
              <div class="box">
                <h3>${icon("lucide:layers")}四层追踪泳道与存证隔离仓</h3>
                <div class="ar-lane">
                  <div class="ar-lane-hd"><span>① 已摸清资产</span><span class="faint mono">${assets.length}</span></div>
                  <div class="ar-lane-list">${assets.length ? assets.map(renderLaneItem) : html`<div class="faint" style="font-size:12px">暂无资产记录</div>`}</div>
                </div>
                <div class="ar-lane">
                  <div class="ar-lane-hd"><span>② 待检接口</span><span class="faint mono">${pending.length}</span></div>
                  <div class="ar-lane-list">${pending.length ? pending.map(renderLaneItem) : html`<div class="faint" style="font-size:12px">暂无待检接口</div>`}</div>
                </div>
                <div class="ar-lane">
                  <div class="ar-lane-hd"><span>③ 已拦截路径</span><span class="faint mono">${blocked.length}</span></div>
                  <div class="ar-lane-list">${blocked.length ? blocked.map(renderLaneItem) : html`<div class="faint" style="font-size:12px">暂无拦截路径</div>`}</div>
                </div>
                <div class="ar-lane">
                  <div class="ar-lane-hd"><span>④ 网关存证隔离仓</span><span class="faint mono" style="color:var(--green)">${vault.length}</span></div>
                  <div class="ar-lane-list">
                    ${vault.length
                      ? vault.map((v) => {
                          const eid = v.evidence_id || v.id || "";
                          const sha = String(v.sha256 || "").slice(0, 12);
                          const isHi = local.highlightedEvidence && eid === local.highlightedEvidence;
                          return html`<div class="ar-lane-item" style="${isHi ? "border-color:var(--accent);color:var(--text)" : ""}">
                            <span>${eid || "存证"} · ${sha || "—"}</span>
                            <span class="faint">${v.gateway_ts || v.timestamp || v.ts || ""}</span>
                          </div>`;
                        })
                      : html`<div class="faint" style="font-size:12px">暂无不可篡改网关存证</div>`}
                  </div>
                </div>
              </div>
            `
          : html`
              <div class="box">
                <h3>${icon("lucide:book-open")}关联排查锦囊<span class="right">${isBlackboxMasked ? "黑盒隐藏" : `${tips.length} 条`}</span></h3>
                ${isBlackboxMasked && !tips.length
                  ? html`<div class="ar-notice" style="margin-top:0">${icon("lucide:lock", "s")}<span>当前为「真实实战（黑盒）」模式，已隐藏关卡漏洞剧透。完成真实存证或熔断复盘后将自动解锁对应专题。</span></div>`
                  : tips.length
                    ? html`<div class="ref-list">${tips.map((tp) => html`
                        <a href="javascript:void 0" data-tip-route="${resolveTipRoute(tp)}">
                          ${icon("lucide:arrow-up-right", "s")}
                          <span class="u" style="color:var(--text)">${resolveTipTitle(tp)}</span>
                        </a>`)}</div>`
                    : html`<p class="desc s" style="margin:0">当前会话尚未匹配关联锦囊，可随时前往「实战武库」检索排查专题。</p>`}
                <div style="margin-top:12px"><button type="button" class="btn sm" id="ar-open-learn">${icon("lucide:book-open")}前往实战武库</button></div>
              </div>
            `}
    `;
  }

  function renderView() {
    if (!isCurrent()) return;
    const sessionActive = isSessionActiveState();
    const scenarios = Array.isArray(local.catalog.scenarios) ? local.catalog.scenarios : [];
    const hasQueryInList = local.selectedTarget && scenarios.some((s) => s.id === local.selectedTarget);
    const st = local.state || {};
    const curStep = st.min_iter_progress?.current ?? (st.steps ? st.steps.length : 0);
    const floorStep = st.min_iter_progress?.floor ?? local.minIterFloor ?? 8;
    const interceptCount = st.min_iter_progress?.intercept_count ?? st.intercept_count ?? 0;
    const sessStatus = st.session?.status || st.status || "";
    const locked = isLockedStatus(sessStatus);
    const bufferStage = Number(st.telemetry?.buffer_stage || 0);
    const isBlackboxUi = local.tier === "realistic" && !locked && !st.session?.token_verified;
    const activeSc = scenarios.find((s) => s.id === local.selectedTarget);
    const heroHue = locked ? 350 : (local.env.gateway_alive || sessionActive) ? 162 : 220;
    const heroTitle = local.selectedTarget
      ? (isBlackboxUi && !isCveTargetId(local.selectedTarget)
        ? `黑盒实战目标 · ${local.selectedTarget}`
        : labTitleZh(local.selectedTarget, activeSc?.title || local.selectedTarget))
      : "攻防演练控制台";
    const dockerText = local.env.docker_running ? "容器引擎在线" : local.env.docker_installed ? "容器引擎未启动" : "未检测到容器引擎";
    const gwText = local.env.gateway_alive ? `网关已唤醒 :${local.env.gateway_port}` : "0 MB 休眠待命";

    view.innerHTML = String(html`
      <div class="hero compact">
        <div class="bg" style="background:${gradient(heroHue, 38, 10)}"></div>
        <div class="art icon" style="background:${gradient(heroHue, 52, 20)}">${icon(locked ? "lucide:shield-alert" : "lucide:swords")}</div>
        <div class="meta">
          <div class="eyebrow" style="color:rgba(255,255,255,.82)">演练控制台 · ${local.backend === "cloud_tunnel" ? "云端隧道 18090" : "本地沙箱 18080"} · ${gwText}</div>
          <div class="title">${heroTitle}</div>
          <div class="line">
            <b>${dockerText}</b>
            <span class="dotsep"></span><span>内存 ${local.env.memory_usage_mb ?? 0} MB</span>
            <span class="dotsep"></span><span>步数 ${curStep}/${floorStep}</span>
            <span class="dotsep"></span><span>拦截 ${interceptCount}</span>
            <span class="dotsep"></span><span>内置 ${scenarios.length} 关 · Vulhub ${fmtNum(local.catalog.vulhub_count || 0)} 靶机</span>
            ${local.tier === "simulation" && bufferStage > 0 ? html`<span class="dotsep"></span><span>缓冲 ${bufferStage}/3</span>` : ""}
          </div>
        </div>
      </div>

      <div class="under-hero" style="--hero-fade:linear-gradient(180deg, hsl(${heroHue} 40% 14% / .55), transparent)">
        <div class="actions">
          ${!local.env.gateway_alive && !sessionActive
            ? html`<button class="play" id="ar-wake" title="一键唤醒内网沙箱" ${local.wakeBusy ? "disabled" : ""}>${local.wakeBusy ? html`<span class="loader"></span>` : icon("lucide:play")}</button>
                <button class="btn primary" id="ar-wake-btn" ${local.wakeBusy ? "disabled" : ""}>${icon("lucide:power")}一键唤醒内网沙箱</button>
                <button class="btn" id="ar-wake-tb" ${local.wakeBusy ? "disabled" : ""}>${icon("lucide:wrench")}连同诊断工具箱唤醒</button>
                <button class="btn" id="ar-env-refresh">${icon("lucide:refresh-cw")}环境自检</button>`
            : !sessionActive
              ? html`<button class="play" id="ar-sess-start" title="启动演练会话">${icon("lucide:play")}</button>
                  <button class="btn primary" id="ar-sess-start-btn">${icon("lucide:play")}启动演练会话</button>
                  <button class="btn" id="ar-env-refresh">${icon("lucide:refresh-cw")}刷新状态</button>`
              : html`<button class="play" id="ar-step-quick" title="执行单步推演" ${local.cmdBusy ? "disabled" : ""}>${local.cmdBusy ? html`<span class="loader"></span>` : icon("lucide:play")}</button>
                  <button class="btn" id="ar-sess-reset">${icon("lucide:refresh-cw")}重置会话</button>
                  <button class="btn danger" id="ar-sess-stop">${icon("lucide:square")}停止会话</button>`}
          <span style="flex:1"></span>
          <label class="search-box" style="flex:0 1 280px;height:36px;padding:0 6px 0 12px">
            ${icon("lucide:flag", "s")}
            <input id="ar-flag-in" value="${local.flagInput}" placeholder="输入一次性会话校验码…" autocomplete="off" spellcheck="false" style="font-size:12.5px" />
            <button class="btn sm" id="ar-flag-btn" type="button">核验</button>
          </label>
        </div>

        <div style="padding:0 28px 34px">
          ${local.wakeNotice ? html`<div class="ar-notice" style="margin:0 0 12px">${icon("lucide:info", "s")}<span>${local.wakeNotice}</span></div>` : ""}

          <div class="filters" style="padding:4px 0 16px">
            <select class="chipf" id="ar-target-sel" title="演练目标场景">
              ${!hasQueryInList && local.selectedTarget
                ? html`<option value="${local.selectedTarget}">${isBlackboxUi && !isCveTargetId(local.selectedTarget) ? `黑盒目标 · ${local.selectedTarget}` : local.selectedTarget}</option>`
                : ""}
              ${scenarios.length
                ? scenarios.map((sc) => {
                    const label = isBlackboxUi ? (sc.masked_title || `黑盒实战节点 · ${sc.id}`) : `${labTitleZh(sc.id, sc.title || sc.id)}（${sc.id}）`;
                    return html`<option value="${sc.id}" ${sc.id === local.selectedTarget ? "selected" : ""}>${label}</option>`;
                  })
                : !local.selectedTarget ? html`<option value="">暂无内置场景</option>` : ""}
            </select>
            <span class="sep"></span>
            ${Object.entries(TIER_LABELS).map(([k, label]) => html`<button type="button" class="chipf ${local.tier === k ? "on" : ""}" data-tier="${k}">${label}</button>`)}
            <span class="sep"></span>
            <select class="chipf" id="ar-mode-sel" title="推演运行模式">
              ${Object.entries(MODE_LABELS).map(([k, label]) => html`<option value="${k}" ${local.mode === k ? "selected" : ""}>运行：${label}</option>`)}
            </select>
            <select class="chipf" id="ar-policy-sel" title="蓝队网关策略">
              ${Object.entries(POLICY_LABELS).map(([k, label]) => html`<option value="${k}" ${local.blueEngine === k ? "selected" : ""}>蓝队：${label}</option>`)}
            </select>
            <select class="chipf" id="ar-backend-sel" title="沙箱后端通道">
              <option value="local" ${local.backend === "local" ? "selected" : ""}>通道：本地沙箱 18080</option>
              <option value="cloud_tunnel" ${local.backend === "cloud_tunnel" ? "selected" : ""}>通道：云端隧道 18090</option>
            </select>
          </div>

          ${renderVulhubNotice()}
          ${renderLockoutBanner()}

          <div class="cols" style="grid-template-columns:minmax(0, 1fr) 380px">
            <div>
              <div class="box tint" style="--h:hsl(${heroHue} 55% 45%)">
                <h3>${icon("lucide:rocket")}自动化推演指令</h3>
                <div class="ar-cmdbar">
                  <input class="input" style="flex:1 1 240px;height:36px" id="ar-dir-in" value="${local.directive}" placeholder="输入诊断方向（例如：检测 /api/users 越权与参数边界）…" />
                  <label class="chipf" style="cursor:default" title="最小探测步数门禁下限">
                    <span>最小步数</span>
                    <input class="ar-floor-in" id="ar-floor-in" type="number" min="1" max="50" value="${local.minIterFloor}" />
                  </label>
                  <button class="btn sm" id="ar-step-btn" ${local.cmdBusy ? "disabled" : ""}>
                    ${local.cmdBusy ? html`<span class="loader" style="width:12px;height:12px"></span>` : icon("lucide:play")}单步规划
                  </button>
                  <button class="btn primary sm" id="ar-auto-btn" ${local.cmdBusy ? "disabled" : ""}>
                    ${icon("lucide:rocket")}自动推进 (4步)
                  </button>
                </div>
              </div>

              ${renderPendingApproval()}
              ${renderStepsTimeline()}
              ${renderDockDrawer()}
            </div>

            <div>
              ${renderCockpit()}
            </div>
          </div>
        </div>
      </div>
    `);

    bindEvents();
  }

  function bindEvents() {
    const wakeBtn = $("#ar-wake", view);
    if (wakeBtn) wakeBtn.onclick = () => handleWake(false);
    const wakeBtn2 = $("#ar-wake-btn", view);
    if (wakeBtn2) wakeBtn2.onclick = () => handleWake(false);
    const wakeTbBtn = $("#ar-wake-tb", view);
    if (wakeTbBtn) wakeTbBtn.onclick = () => handleWake(true);
    const envRefBtn = $("#ar-env-refresh", view);
    if (envRefBtn) envRefBtn.onclick = () => refreshAll();
    const stepQuick = $("#ar-step-quick", view);
    if (stepQuick) stepQuick.onclick = () => runCommander(false, 1);

    const targetSel = $("#ar-target-sel", view);
    if (targetSel) {
      targetSel.onchange = async (e) => {
        const nextTarget = e.target.value;
        local.selectedTarget = nextTarget;
        if (isCveTargetId(nextTarget)) {
          local.manualForm.path = `/env/${cveToSlug(nextTarget)}/`;
        }
        if (isSessionActiveState() && nextTarget) {
          try {
            const res = await invoke("arena_start_session", {
              targetId: nextTarget,
              mode: local.mode,
              tier: local.tier,
              blueEngine: local.blueEngine,
            });
            applyCommandResponse(res);
            toast(`已切换演练目标至 ${nextTarget}`);
          } catch (err) {
            toast("切换目标提示：" + String(err));
          }
        }
        if (isCurrent()) renderView();
      };
    }

    $$("[data-tier]", view).forEach((b) => {
      b.onclick = async () => {
        const nextTier = b.dataset.tier;
        local.tier = nextTier;
        if (nextTier === "simulation") local.cockpitTab = "tips";
        renderView();
        if (isSessionActiveState()) {
          try {
            const res = await invoke("arena_update_session", {
              mode: local.mode,
              tier: nextTier,
              blueEngine: local.blueEngine,
            });
            applyCommandResponse(res);
            toast(nextTier === "realistic" ? "已切换为真实实战（黑盒隐藏剧透 + 100分全局熔断）" : "已切换为模拟演练（半明牌锦囊 + 三段教学缓冲）");
            if (isCurrent()) renderView();
          } catch (err) {
            toast("同步分级模式失败：" + String(err));
          }
        }
      };
    });

    const modeSel = $("#ar-mode-sel", view);
    if (modeSel) {
      modeSel.onchange = async (e) => {
        const nextMode = e.target.value;
        local.mode = nextMode;
        if (isSessionActiveState()) {
          try {
            const res = await invoke("arena_update_session", {
              mode: nextMode,
              tier: local.tier,
              blueEngine: local.blueEngine,
            });
            applyCommandResponse(res);
          } catch (err) {
            toast("同步运行模式失败：" + String(err));
          }
        }
        if (isCurrent()) renderView();
      };
    }

    const polSel = $("#ar-policy-sel", view);
    if (polSel) {
      polSel.onchange = async (e) => {
        const nextPolicy = e.target.value;
        local.blueEngine = nextPolicy;
        if (isSessionActiveState()) {
          try {
            const res = await invoke("arena_update_session", {
              mode: local.mode,
              tier: local.tier,
              blueEngine: nextPolicy,
            });
            applyCommandResponse(res);
          } catch (err) {
            toast("同步网关策略失败：" + String(err));
          }
        }
        if (isCurrent()) renderView();
      };
    }

    const backSel = $("#ar-backend-sel", view);
    if (backSel) {
      backSel.onchange = async (e) => {
        const next = e.target.value;
        try {
          await invoke("arena_set_backend", { backend: next });
          local.backend = next;
          local.wakeNotice = "";
          toast(next === "cloud_tunnel" ? "已切换至云端隧道 18090" : "已切换至本地沙箱 18080");
          await refreshAll();
        } catch (err) {
          toast("切换后端通道失败：" + String(err));
        }
      };
    }

    const vhStartBtn = $("#ar-vh-start", view);
    if (vhStartBtn) vhStartBtn.onclick = () => handleVulhubStart(local.selectedTarget || local.env?.active_vulhub?.cve);
    const vhStopBtn = $("#ar-vh-stop", view);
    if (vhStopBtn) vhStopBtn.onclick = () => handleVulhubStop();
    const vhBackBtn = $("#ar-vh-back-cve", view);
    if (vhBackBtn) {
      vhBackBtn.onclick = () => {
        const cve = isCveTargetId(local.selectedTarget) ? local.selectedTarget.toUpperCase() : (local.env?.active_vulhub?.cve || "");
        if (cve) go("/v/" + encodeURIComponent(cve));
      };
    }
    const vhProbeBtn = $("#ar-vh-probe", view);
    if (vhProbeBtn) {
      vhProbeBtn.onclick = async () => {
        const cve = isCveTargetId(local.selectedTarget) ? local.selectedTarget.toUpperCase() : (local.env?.active_vulhub?.cve || "");
        const route = local.env?.active_vulhub?.route || `/env/${cveToSlug(cve)}/`;
        local.manualForm.method = "GET";
        local.manualForm.path = route;
        local.drawerCollapsed = false;
        local.drawerTab = "manual";
        local.manualBusy = true;
        renderView();
        try {
          const res = await invoke("arena_manual_probe", {
            method: "GET",
            path: route,
            headers: safeJsonParse(local.manualForm.headers, {}),
            body: "",
          });
          local.manualResult = res?.probe || res;
          applyCommandResponse(res);
          toast(`已完成 ${route} 网关探测存证`);
        } catch (err) {
          local.manualResult = { error: String(err) };
          toast("探测靶机路由提示：" + String(err));
        } finally {
          local.manualBusy = false;
          if (isCurrent()) renderView();
        }
      };
    }

    const lockoutResetBtn = $("#ar-lockout-reset", view);
    if (lockoutResetBtn) {
      lockoutResetBtn.onclick = async () => {
        try {
          const res = await invoke("arena_reset_session", {});
          applyCommandResponse(res);
          toast("已重置战局并解除全局熔断");
          renderView();
        } catch (err) {
          toast("重置失败：" + String(err));
        }
      };
    }

    const doStartSession = async () => {
      try {
        const res = await invoke("arena_start_session", {
          targetId: local.selectedTarget,
          mode: local.mode,
          tier: local.tier,
          blueEngine: local.blueEngine,
        });
        applyCommandResponse(res);
        toast("演练会话已启动");
        renderView();
      } catch (err) {
        toast("启动会话提示：" + String(err));
      }
    };
    const startBtn = $("#ar-sess-start", view);
    if (startBtn) startBtn.onclick = doStartSession;
    const startBtn2 = $("#ar-sess-start-btn", view);
    if (startBtn2) startBtn2.onclick = doStartSession;

    const resetBtn = $("#ar-sess-reset", view);
    if (resetBtn) {
      resetBtn.onclick = async () => {
        try {
          const res = await invoke("arena_reset_session", {});
          applyCommandResponse(res);
          toast("会话已重置");
          renderView();
        } catch (err) {
          toast("重置失败：" + String(err));
        }
      };
    }

    const stopBtn = $("#ar-sess-stop", view);
    if (stopBtn) {
      stopBtn.onclick = async () => {
        try {
          await invoke("arena_stop_session", {});
          local.state = null;
          emitState();
          toast("会话已停止");
          renderView();
        } catch (err) {
          toast("停止失败：" + String(err));
        }
      };
    }

    const flagIn = $("#ar-flag-in", view);
    if (flagIn) flagIn.oninput = (e) => { local.flagInput = e.target.value; };
    const flagBtn = $("#ar-flag-btn", view);
    if (flagBtn) {
      flagBtn.onclick = async () => {
        const flag = local.flagInput.trim();
        if (!flag) return toast("请输入会话校验码");
        try {
          const res = await invoke("arena_submit_flag", { flag });
          applyCommandResponse(res);
          toast(res?.message || (res?.verified ? "校验码核验通过" : "校验码核验未通过"));
          renderView();
        } catch (err) {
          toast("核验失败：" + String(err));
        }
      };
    }

    const dirIn = $("#ar-dir-in", view);
    if (dirIn) dirIn.oninput = (e) => { local.directive = e.target.value; };
    const floorIn = $("#ar-floor-in", view);
    if (floorIn) floorIn.onchange = (e) => { local.minIterFloor = Math.max(1, Number(e.target.value) || 8); };
    const stepBtn = $("#ar-step-btn", view);
    if (stepBtn) stepBtn.onclick = () => runCommander(false, 1);
    const autoBtn = $("#ar-auto-btn", view);
    if (autoBtn) autoBtn.onclick = () => runCommander(true, 4);

    const approveBtn = $("#ar-approve-btn", view);
    if (approveBtn) {
      approveBtn.onclick = async () => {
        const method = ($("#ar-pend-method", view)?.value || "GET").trim();
        const path = ($("#ar-pend-path", view)?.value || "/").trim();
        const headers = safeJsonParse($("#ar-pend-headers", view)?.value, {});
        const body = $("#ar-pend-body", view)?.value || "";
        try {
          const res = await invoke("arena_approve_pending", {
            modifiedRequest: { method, path, headers, body },
          });
          applyCommandResponse(res);
          toast("已批准并执行探测");
          renderView();
        } catch (err) {
          toast("审批执行失败：" + String(err));
        }
      };
    }

    $$("[data-ev]", view).forEach((el) => {
      el.onclick = () => {
        const eid = el.dataset.ev;
        local.highlightedEvidence = eid;
        local.cockpitTab = "lanes";
        copy(eid, `已复制存证编号 ${eid}`);
        renderView();
      };
    });

    const drawerToggle = $("#ar-drawer-toggle", view);
    if (drawerToggle) {
      drawerToggle.onclick = () => {
        local.drawerCollapsed = !local.drawerCollapsed;
        renderView();
      };
    }
    $$("[data-dtab]", view).forEach((b) => {
      b.onclick = () => {
        local.drawerCollapsed = false;
        local.drawerTab = b.dataset.dtab;
        renderView();
      };
    });
    $$("[data-ctab]", view).forEach((b) => {
      b.onclick = () => {
        local.cockpitTab = b.dataset.ctab;
        renderView();
      };
    });

    const manM = $("#ar-man-method", view);
    if (manM) manM.onchange = (e) => { local.manualForm.method = e.target.value; };
    const manP = $("#ar-man-path", view);
    if (manP) manP.oninput = (e) => { local.manualForm.path = e.target.value; };
    const manH = $("#ar-man-headers", view);
    if (manH) manH.oninput = (e) => { local.manualForm.headers = e.target.value; };
    const manB = $("#ar-man-body", view);
    if (manB) manB.oninput = (e) => { local.manualForm.body = e.target.value; };
    const manSend = $("#ar-man-send", view);
    if (manSend) {
      manSend.onclick = async () => {
        local.manualBusy = true;
        renderView();
        try {
          const res = await invoke("arena_manual_probe", {
            method: local.manualForm.method,
            path: local.manualForm.path,
            headers: safeJsonParse(local.manualForm.headers, {}),
            body: local.manualForm.body,
          });
          local.manualResult = res?.probe || res;
          applyCommandResponse(res);
        } catch (err) {
          local.manualResult = { error: String(err) };
        } finally {
          local.manualBusy = false;
          if (isCurrent()) renderView();
        }
      };
    }

    const tbSel = $("#ar-tb-select", view);
    if (tbSel) tbSel.onchange = (e) => { local.toolForm.toolId = e.target.value; renderView(); };
    const tbPar = $("#ar-tb-params", view);
    if (tbPar) tbPar.oninput = (e) => { local.toolForm.paramsText = e.target.value; };
    const tbRun = $("#ar-tb-run", view);
    if (tbRun) {
      tbRun.onclick = async () => {
        local.toolForm.busy = true;
        local.toolForm.runningTaskId = "*";
        local.toolForm.degraded = false;
        renderView();
        try {
          const res = await invoke("arena_toolbelt_run", {
            toolId: local.toolForm.toolId,
            params: safeJsonParse(local.toolForm.paramsText, {}),
          });
          local.toolForm.result = res;
          local.toolForm.degraded = Boolean(res?.degraded);
          applyCommandResponse(res);
        } catch (err) {
          local.toolForm.result = String(err);
        } finally {
          local.toolForm.busy = false;
          local.toolForm.runningTaskId = null;
          if (isCurrent()) renderView();
        }
      };
    }
    const tbStop = $("#ar-tb-stop", view);
    if (tbStop) {
      tbStop.onclick = async () => {
        const tid = local.toolForm.runningTaskId || "*";
        try {
          await invoke("arena_toolbelt_stop", { taskId: tid });
          local.toolForm.runningTaskId = null;
          local.toolForm.busy = false;
          toast("工具任务已停止");
          renderView();
        } catch (err) {
          toast("停止任务失败：" + String(err));
        }
      };
    }

    $$("[data-patch]", view).forEach((b) => {
      b.onclick = async () => {
        const fid = b.dataset.patch;
        local.patchBusyId = fid;
        renderView();
        try {
          const res = await invoke("arena_cypherfix_patch", { findingId: fid });
          local.patchCache.set(fid, res);
          applyCommandResponse(res);
          toast("补丁已生成并尝试热加载");
        } catch (err) {
          toast("生成补丁失败：" + String(err));
        } finally {
          local.patchBusyId = null;
          if (isCurrent()) renderView();
        }
      };
    });
    $$("[data-retest]", view).forEach((b) => {
      b.onclick = async () => {
        const fid = b.dataset.retest;
        local.retestBusyId = fid;
        renderView();
        try {
          const res = await invoke("arena_retest_finding", { findingId: fid });
          local.retestCache.set(fid, res);
          applyCommandResponse(res);
          toast(`回归重放完成：${RETEST_ZH[res?.status || res?.retest_status] || res?.status || "已更新"}`);
        } catch (err) {
          toast("回归重放失败：" + String(err));
        } finally {
          local.retestBusyId = null;
          if (isCurrent()) renderView();
        }
      };
    });

    $$("[data-tip-route]", view).forEach((el) => {
      el.onclick = () => {
        const clean = String(el.dataset.tipRoute || "/learn").replace(/^#+/, "");
        go(clean.startsWith("/") ? clean : "/" + clean);
      };
    });
    const openLearn = $("#ar-open-learn", view);
    if (openLearn) openLearn.onclick = () => go("/learn");
  }

  // Paint immediately on frame 0 from cached/default standby snapshot so screen switching never stalls.
  renderView();
  refreshAll({ preserveFocus: true }).then(async () => {
    if (queryAutowake && isCveTargetId(queryTarget) && !local.autowakeDone && isCurrent()) {
      local.autowakeDone = true;
      await handleVulhubStart(queryTarget);
    }
  });
}
