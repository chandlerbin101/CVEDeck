import { html, icon, invoke, $, $$, toast, fmtNum, fmtDate, ago, store, openUrl } from "../core.js";

const PROVIDERS = [
  ["local_agy", "Local AGY CLI（免 API Key · 受限只读本地引擎）"],
  ["local_gemini", "Local Gemini CLI（免 API Key · 备用本地 CLI）"],
  ["openai", "OpenAI / 兼容接口（支持自定义 Base URL）"],
  ["gemini", "Google Gemini API"],
  ["anthropic", "Anthropic (Claude)"],
];

export async function settings({ view, isCurrent }) {
  view.className = "view";
  if (!store.settings || !store.stats) {
    view.innerHTML = String(html`
      <div style="padding:10px 0 18px"><div class="eyebrow">系统配置</div><h1 class="h-xl" style="font-size:42px">偏好设置</h1></div>
      <div style="padding:36px;text-align:center"><span class="loader"></span></div>`);
  }
  const [s, st, sync] = await Promise.all([
    invoke("get_settings"),
    store.stats ? Promise.resolve(store.stats) : invoke("stats"),
    invoke("sync_status"),
  ]);
  store.settings = s;
  store.stats = st;
  if (isCurrent && !isCurrent()) return;
  view.innerHTML = String(html`
    <div style="padding:10px 0 18px"><div class="eyebrow">系统配置</div><h1 class="h-xl" style="font-size:42px">偏好设置</h1></div>
    <div class="cols" style="grid-template-columns:minmax(0,1fr) minmax(0,1fr)">
      <div>
        <div class="box"><h3>${icon("lucide:refresh-cw")}数据同步</h3>
          <dl class="kv"><dt>上次同步</dt><dd>${st.last_sync ? `${fmtDate(st.last_sync)} · ${ago(st.last_sync)}` : "从未同步"}</dd>
            <dt>最新收录</dt><dd>${fmtDate(st.newest)}</dd>
            <dt>本地数据库</dt><dd>${(st.db_bytes / 1048576).toFixed(0)} MB · <span class="mono" style="font-size:12px">${s.data_dir}</span></dd></dl>
          <div class="field" style="margin-top:14px"><label>数据距上次同步超过此时长后自动更新</label>
            <select class="input" id="s-auto">${[[0, "从不（仅手动同步）"], [3, "3 小时"], [6, "6 小时"], [12, "12 小时"], [24, "1 天"], [72, "3 天"]].map(([v, l]) => html`<option value="${v}" ${s.auto_sync_hours == v ? "selected" : ""}>${l}</option>`)}</select></div>
          <div style="display:flex;gap:8px;flex-wrap:wrap">
            <button class="btn primary" id="s-sync" ${sync.running ? "disabled" : ""}>${icon("lucide:refresh-cw")}立即同步</button>
            <button class="btn" id="s-full" ${sync.running ? "disabled" : ""}>${icon("lucide:database")}全量重建</button>
          </div>
          <p class="faint" style="font-size:12px;margin-top:10px">常规同步仅拉取有更新的数据源；全量重建将重新下载完整 NVD 历史与全部情报源。命令行静默同步：<span class="mono">cvedeck --sync</span>（附加 <span class="mono">--full</span> 可执行全量重建）。</p>
        </div>
        <div class="box"><h3>${icon("lucide:boxes")}软件包生态（OSV / GitHub Advisories）</h3>
          <p class="desc s">勾选需要导入受影响软件包及修复版本的生态体系。npm 体量较大（约 220 MB，其中绝大多数为已自动跳过的恶意包报告）。</p>
          <div class="switches">${s.osv_all.map((e) => html`<button class="chipf ${s.osv_ecosystems.includes(e) ? "on" : ""}" data-eco="${e}">${e}</button>`)}</div>
        </div>
      </div>
      <div>
        <div class="box"><h3>${icon("lucide:sparkles")}AI 深度剖析与本地引擎</h3>
          <div class="field"><label>模型服务商 / 执行通道</label><select class="input" id="s-prov">${PROVIDERS.map(([v, l]) => html`<option value="${v}" ${(s.ai_provider || "local_agy") === v ? "selected" : ""}>${l}</option>`)}</select></div>
          <div class="field" id="s-baseurl-wrap" style="display:${s.ai_provider === "openai" ? "flex" : "none"}"><label>自定义 Base URL（可选，默认 https://api.openai.com/v1）</label><input class="input" id="s-baseurl" value="${s.ai_base_url || ""}" placeholder="https://api.openai.com/v1"></div>
          <div class="field"><label>模型名称（留空则使用默认模型）</label><input class="input" id="s-model" value="${s.ai_model || ""}" placeholder="例如：claude-opus-4-5 / gpt-4o / gemini-2.5-pro"></div>
          <div class="field" id="s-key-wrap" style="display:${["local_agy", "local_gemini"].includes(s.ai_provider || "local_agy") ? "none" : "flex"}"><label>API 密钥${s.ai_key_set ? " — 已保存密钥" : ""}</label><input class="input" id="s-key" type="password" placeholder="${s.ai_key_set ? "••••••••  （留空则保持不变）" : "粘贴你的 API Key"}"></div>
          <div class="field"><label>每次同步后自动撰写分析报告</label>
            <div style="display:flex;gap:8px"><select class="input" id="s-aiauto" style="flex:1"><option value="1" ${s.ai_auto ? "selected" : ""}>开启 — 自动剖析新入库 KEV 及近期严重/已公开利用的 CVE</option><option value="0" ${!s.ai_auto ? "selected" : ""}>关闭</option></select>
            <input class="input" id="s-aicount" type="number" min="1" max="200" value="${s.ai_auto_count}" style="width:90px" title="单次同步最多生成的报告数量"></div></div>
          <div style="display:flex;gap:8px;flex-wrap:wrap">
            <button class="btn primary" id="s-ai-save">${icon("lucide:save")}保存 AI 设置</button>
            <button class="btn" id="s-cli-probe">${icon("lucide:terminal")}检测本地 CLI 状态</button>
          </div>
          <div id="s-cli-out"></div>
          <p class="faint" style="font-size:12px;margin-top:10px">local_agy / local_gemini 通道无需 API Key；云端密钥仅存于本地数据库中，且只会发往你指定的模型服务商。</p>
        </div>
        <div class="box"><h3>${icon("si:github")}GitHub 令牌（可选）</h3>
          <p class="desc s">实时检索 GitHub PoC 仓库需调用 GitHub API：未配置时限速 10 次/分钟，配置后提升至 30 次/分钟。创建一个无需任何额外权限的 Fine-grained Token 即可。</p>
          <div style="display:flex;gap:8px"><input class="input" id="s-gh" type="password" style="flex:1" placeholder="${s.github_token_set ? "已保存令牌" : "github_pat_…"}"><button class="btn" id="s-gh-save">保存</button></div>
        </div>
        <div class="box"><h3>${icon("si:virustotal")}VirusTotal（可选）</h3>
          <p class="desc s">检索并列出带有对应 CVE 标签的样本与利用文件。VirusTotal 仅对 <b>Intelligence / 高级版</b> 密钥开放此查询接口，免费密钥不会返回结果；未配置时详情页将直接提供 VirusTotal 跳转链接。</p>
          <div style="display:flex;gap:8px"><input class="input" id="s-vt" type="password" style="flex:1" placeholder="${s.vt_key_set ? "已保存密钥" : "VirusTotal API Key"}"><button class="btn" data-key="vt_key" data-in="s-vt">保存</button></div>
        </div>
        <div class="box"><h3>${icon("lucide:database")}CVE Details（可选）</h3>
          <p class="desc s">调用 cvedetails.com API 需要令牌（免费注册后在 Settings → API 获取），可为每条漏洞补充产品、利用与扩展评分数据。</p>
          <div style="display:flex;gap:8px"><input class="input" id="s-cd" type="password" style="flex:1" placeholder="${s.cvedetails_key_set ? "已保存令牌" : "CVE Details API Token"}"><button class="btn" data-key="cvedetails_key" data-in="s-cd">保存</button></div>
        </div>
        <div class="box"><h3>${icon("lucide:info")}关于 CVEDeck</h3>
          <dl class="kv"><dt>版本</dt><dd>CVEDeck 0.2（中文汉化版）</dd><dt>本地情报库</dt><dd>${fmtNum(st.total)} 条漏洞 · ${fmtNum(st.cwe)} CWE · ${fmtNum(st.capec)} CAPEC</dd>
          <dt>利用与检测</dt><dd>${fmtNum(st.edb)} Exploit-DB · ${fmtNum(st.msf)} Metasploit · ${fmtNum(st.nuclei)} Nuclei · ${fmtNum(st.poc)} GitHub PoC</dd>
          <dt>软件包记录</dt><dd>${fmtNum(st.packages)} 条受影响组件记录</dd>
          <dt>界面主题</dt><dd>自动实时跟随桌面主题配置文件（~/.config/themes/current.json）。</dd></dl>
          <p class="faint" style="font-size:12px;margin-top:10px">上游数据来源：NIST NVD、CISA KEV、FIRST EPSS、Exploit-DB (OffSec)、Rapid7 Metasploit、ProjectDiscovery nuclei-templates、nomi-sec PoC-in-GitHub、OSV.dev / GitHub Advisory Database、MITRE CWE / CAPEC / ATT&CK、CTID 映射、Vulhub、cve.org。</p>
        </div>
      </div>
    </div>`);
  $("#s-auto", view).onchange = (e) => invoke("set_setting", { key: "auto_sync_hours", value: e.target.value }).then(() => toast("已保存"));
  $("#s-sync", view).onclick = () => { invoke("sync_start", { full: false }); toast("已启动增量同步"); };
  $("#s-full", view).onclick = () => { invoke("sync_start", { full: true }); toast("已启动全量重建"); };
  $$("[data-eco]", view).forEach((b) => (b.onclick = async () => {
    b.classList.toggle("on");
    const on = $$("[data-eco].on", view).map((x) => x.dataset.eco);
    await invoke("set_setting", { key: "osv_ecosystems", value: on.length ? on.join(",") : "-" });
    toast("已保存 — 将于下次同步生效");
  }));
  const provEl = $("#s-prov", view);
  const toggleFields = () => {
    const v = provEl.value;
    $("#s-baseurl-wrap", view).style.display = v === "openai" ? "flex" : "none";
    $("#s-key-wrap", view).style.display = (v === "local_agy" || v === "local_gemini") ? "none" : "flex";
  };
  provEl.onchange = toggleFields;
  toggleFields();

  $("#s-ai-save", view).onclick = async () => {
    await invoke("set_setting", { key: "ai_provider", value: provEl.value });
    await invoke("set_setting", { key: "ai_model", value: $("#s-model", view).value.trim() });
    const baseUrl = $("#s-baseurl", view).value.trim();
    await invoke("set_setting", { key: "ai_base_url", value: baseUrl });
    const k = $("#s-key", view).value.trim();
    if (k) await invoke("set_setting", { key: "ai_key", value: k });
    await invoke("set_setting", { key: "ai_auto", value: $("#s-aiauto", view).value });
    await invoke("set_setting", { key: "ai_auto_count", value: String($("#s-aicount", view).value || 12) });
    store.settings = await invoke("get_settings");
    toast("AI 设置已保存");
  };

  $("#s-cli-probe", view).onclick = async () => {
    const out = $("#s-cli-out", view);
    out.innerHTML = '<div style="margin-top:12px;font-size:12.5px" class="muted"><span class="loader"></span> 正在检测本地 CLI 与只读锁死状态…</div>';
    try {
      const res = await invoke("ai_probe_local_cli");
      const a = res?.agy || {};
      const g = res?.gemini || {};
      out.innerHTML = String(html`<div class="cli-grid">
        <div class="cli-card">
          <div class="cli-hd"><b>AGY CLI</b><span class="phase ${a.available ? "defend" : "exploit"}">${a.available ? "可用" : "不可用"}</span></div>
          <dl class="kv" style="grid-template-columns:84px minmax(0,1fr);font-size:12px">
            <dt>路径</dt><dd class="mono">${a.path || "—"}</dd>
            <dt>版本</dt><dd class="mono">${a.version || "—"}</dd>
            <dt>登录态</dt><dd>${a.logged_in ? "已登录" : "未登录 / 未知"}</dd>
            <dt>只读锁死</dt><dd><span class="phase ${a.lockdown_ok ? "defend" : "detect"}">${a.lockdown_ok ? "自检通过" : "未通过 / 受限"}</span></dd>
          </dl>
          ${a.detail ? html`<p class="faint" style="font-size:11.5px;margin:8px 0 0">${a.detail}</p>` : ""}
        </div>
        <div class="cli-card">
          <div class="cli-hd"><b>Gemini CLI</b><span class="phase ${g.available ? "defend" : "exploit"}">${g.available ? "可用" : "不可用"}</span></div>
          <dl class="kv" style="grid-template-columns:84px minmax(0,1fr);font-size:12px">
            <dt>路径</dt><dd class="mono">${g.path || "—"}</dd>
          </dl>
          ${g.detail ? html`<p class="faint" style="font-size:11.5px;margin:8px 0 0">${g.detail}</p>` : ""}
        </div>
      </div>`);
    } catch (err) {
      out.innerHTML = String(html`<p class="muted" style="margin-top:10px;font-size:12.5px">检测接口暂不可用：${String(err)}</p>`);
    }
  };
  $("#s-gh-save", view).onclick = async () => {
    await invoke("set_setting", { key: "github_token", value: $("#s-gh", view).value.trim() });
    toast("GitHub 令牌已保存");
  };
  for (const b of view.querySelectorAll("[data-key]")) b.onclick = async () => {
    await invoke("set_setting", { key: b.dataset.key, value: $("#" + b.dataset.in, view).value.trim() });
    toast("已保存");
  };
}
