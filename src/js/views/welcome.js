import { html, icon, invoke, $ } from "../core.js";

const SOURCES = [
  ["MITRE CWE / CAPEC", "漏洞弱点与攻击模式知识目录——原理解析之源"],
  ["NVD", "自 1999 年起的 NIST 完整 CVE 档案（逾 30 万条）"],
  ["CISA KEV", "官方确认已在野活跃利用的高危漏洞目录"],
  ["EPSS", "覆盖全量 CVE 的每日被利用概率预测模型"],
  ["Exploit-DB", "OffSec 维护的公开漏洞利用代码档案馆"],
  ["Metasploit", "Rapid7 利用模块元数据——开箱即用"],
  ["Nuclei", "ProjectDiscovery 社区自动化检测模板"],
  ["GitHub PoCs", "按 CVE 索引的开源概念验证仓库"],
  ["OSV / GitHub Advisories", "涵盖 17 大生态的受影响软件包与修复版本"],
  ["建立索引", "自动分类归档、热度排序与全文检索构建"],
];

export function welcome(view) {
  view.innerHTML = String(html`<div class="welcome fade-in">
    <div class="logo-big">${icon("lucide:shield-half")}</div>
    <h1 class="h-l">正在构筑你的离线漏洞情报库</h1>
    <p class="lead" style="margin:10px auto 0">首次同步会将全球公开漏洞档案——历年 CVE、公开利用代码、Metasploit 模块、Nuclei 模板与补丁信息——完整拉取至本地数据库。此后一切检索秒级响应、完全离线可用。下载体量约 600 MB，耗时约 10–25 分钟，完成后即可畅快浏览。</p>
    <div style="margin-top:22px;display:flex;gap:10px;justify-content:center">
      <button class="btn primary" id="w-start">${icon("lucide:download")}开始首次同步</button>
    </div>
    <div class="src-grid" id="w-src">${SOURCES.map(([n, d]) => html`<div data-src="${n}"><b>${n}</b><span>${d}</span></div>`)}</div>
  </div>`);
  $("#w-start", view).onclick = () => invoke("sync_start", { full: false });
  document.addEventListener("sync-status", function upd(e) {
    const grid = $("#w-src");
    if (!grid) return document.removeEventListener("sync-status", upd);
    const s = e.detail;
    let passed = true;
    for (const el of grid.children) {
      const cur = s.running && el.dataset.src === s.stage;
      if (cur) passed = false;
      el.classList.toggle("cur", cur);
      el.classList.toggle("done", s.running ? passed && !cur : !!s.finished);
    }
    const b = $("#w-start");
    if (b) { b.disabled = s.running; b.innerHTML = s.running ? `<span class="loader"></span> 同步中 — ${s.stage}` : b.innerHTML; }
  });
}
