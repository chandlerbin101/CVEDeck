// "Ask CVEDeck": multi-provider assistant that answers from the local library.

import { html, icon, invoke, listen, $, $$, go, openUrl, parseHash, cat, store } from "./core.js";

const KEY = "cvedeck-chat";
let msgs = JSON.parse(sessionStorage.getItem(KEY) || "[]");
let busy = false;

const save = () => sessionStorage.setItem(KEY, JSON.stringify(msgs.slice(-40)));
const STEP = {
  search_vulnerabilities: (i) => `正在检索本地漏洞库${i.query ? `：“${i.query}”` : ""}`,
  get_vulnerability: (i) => `正在查阅 ${i.id} 详情`,
  product_versions: (i) => `正在核查 ${i.product}${i.version ? " " + i.version : ""} 受影响版本`,
  find_product: (i) => `正在查找产品“${i.name}”`,
  library_stats: () => "正在读取本地库统计",
  search_h1_reports: (i) => `正在检索 H1 历史披露案例${i.query ? `：“${i.query}”` : ""}`,
  get_devox_pack: (i) => `正在调阅排查专题“${i.id || ""}”`,
};

const PROV_NAMES = {
  local_agy: "本地 AGY",
  local_gemini: "本地 Gemini",
  openai: "OpenAI",
  gemini: "Gemini",
  anthropic: "Claude",
};
const currentProvLabel = () => PROV_NAMES[store.settings?.ai_provider || "local_agy"] || "本地 AI";

function suggestions() {
  const p = parseHash().path;
  const id = p.startsWith("/v/") ? decodeURIComponent(p.slice(3)) : null;
  if (id) return [`像写 CTF Write-up 一样剖析 ${id}`, `如何在本地靶场一步步复现利用 ${id}？`, `如何检测并彻底修复 ${id}？`];
  if (p.startsWith("/p/")) { const [, , v, pr] = p.split("/"); return [`${decodeURIComponent(pr)} 目前哪些版本最安全？`, `${decodeURIComponent(pr)} 有哪些自带公开利用的高危漏洞？`]; }
  if (p.startsWith("/c/")) { const s = p.slice(3); const cn = cat(s)?.name || s; return [`打 CTF 时，${cn} 方向有哪些必知经典漏洞？`, `给我规划一条 ${cn} 的系统学习路线`]; }
  return ["PHP 8.1 哪些版本存在 RCE 漏洞？", "近期已在野利用且配有 Metasploit 模块的 RCE 有哪些？", "零基础入门 Pwn CTF 该从哪儿学起？", "PostgreSQL 13 有哪些带公开利用代码的漏洞？"];
}

function linkify(root) {
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  const nodes = [];
  while (walker.nextNode()) if (/(CVE-\d{4}-\d{4,}|GHSA-[\w-]{14})/.test(walker.currentNode.data) && !walker.currentNode.parentElement.closest("a,pre,code")) nodes.push(walker.currentNode);
  for (const n of nodes) {
    const span = document.createElement("span");
    span.innerHTML = n.data.replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" })[c]).replace(/(CVE-\d{4}-\d{4,}|GHSA-[\w-]{14})/g, '<a class="vlink" data-v="$1">$1</a>');
    n.replaceWith(span);
  }
}

function render() {
  const provBadge = $("#ask-prov");
  if (provBadge) provBadge.textContent = currentProvLabel();
  const box = $("#ask-log");
  if (!box) return;
  if (!msgs.length) {
    box.innerHTML = String(html`<div class="ask-empty">
      <div class="ask-logo">${icon("lucide:sparkles", "l")}</div>
      <b>关于漏洞，有问必答</b>
      <p>所有回答均由 ${currentProvLabel()} 实时查阅你的本地漏洞库（NVD、KEV、公开利用、ATT&CK、Devox 与靶场）后给出，言之有据。</p>
      <div class="ask-sugg">${suggestions().map((s) => html`<button data-s="${s}">${s}</button>`)}</div></div>`);
    return;
  }
  box.innerHTML = String(html`${msgs.map((m, i) => m.role === "user"
    ? html`<div class="ask-u">${m.content}</div>`
    : html`<div class="ask-a ${m.error ? "err" : ""}"><div class="md" data-i="${i}"></div></div>`)}
    ${busy ? html`<div class="ask-a"><div class="ask-steps" id="ask-steps"><span class="loader" style="width:14px;height:14px"></span><span>思考中…</span></div></div>` : ""}`);
  for (const el of $$(".ask-a .md", box)) {
    const m = msgs[+el.dataset.i];
    el.innerHTML = window.DOMPurify.sanitize(window.marked.parse(m.content || ""));
    for (const pre of $$("pre code", el)) window.hljs?.highlightElement(pre);
    linkify(el);
  }
  box.scrollTop = box.scrollHeight;
}

async function send(text) {
  text = text.trim();
  if (!text || busy) return;
  msgs.push({ role: "user", content: text });
  busy = true; render(); save();
  try {
    const answer = await invoke("chat_turn", { history: msgs.filter((m) => !m.error).map(({ role, content }) => ({ role, content })) });
    msgs.push({ role: "assistant", content: answer });
  } catch (e) {
    msgs.push({ role: "assistant", content: String(e), error: true });
  }
  busy = false; save(); render();
}

export function toggleAsk(force) {
  const app = $(".app");
  const open = force ?? !app.classList.contains("ask-open");
  app.classList.toggle("ask-open", open);
  if (open) { render(); setTimeout(() => $("#ask-in")?.focus(), 60); }
}

export function initAsk() {
  const panel = document.createElement("aside");
  panel.className = "ask";
  panel.innerHTML = String(html`
    <div class="ask-h">${icon("lucide:sparkles")}<b>问 CVEDeck</b><span class="faint" id="ask-prov">${currentProvLabel()}</span><span class="grow"></span>
      <button class="ibtn" id="ask-new" title="新建对话">${icon("lucide:square-pen")}</button>
      <button class="ibtn" id="ask-x" title="关闭 (Ctrl+J)">${icon("lucide:x")}</button></div>
    <div class="ask-log" id="ask-log"></div>
    <form class="ask-f" id="ask-f"><textarea id="ask-in" rows="1" placeholder="询问 CVE 详情、产品受影响版本或利用思路…"></textarea>
      <button class="play sm" title="发送 (Enter)">${icon("lucide:arrow-up")}</button></form>`);
  $(".app").appendChild(panel);
  const input = $("#ask-in");
  $("#ask-f").onsubmit = (e) => { e.preventDefault(); const t = input.value; input.value = ""; input.style.height = ""; send(t); };
  input.addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); $("#ask-f").requestSubmit(); } });
  input.addEventListener("input", () => { input.style.height = ""; input.style.height = Math.min(input.scrollHeight, 160) + "px"; });
  $("#ask-x").onclick = () => toggleAsk(false);
  $("#ask-new").onclick = () => { msgs = []; save(); render(); };
  $("#ask-log").onclick = (e) => {
    const s = e.target.closest("[data-s]"); if (s) return send(s.dataset.s);
    const v = e.target.closest("[data-v]"); if (v) return go("/v/" + v.dataset.v);
    const a = e.target.closest("a[href]"); if (a) { e.preventDefault(); openUrl(a.getAttribute("href")); }
  };
  listen("chat-step", (e) => {
    const el = $("#ask-steps"); if (!el) return;
    const f = STEP[e.payload.tool]; const line = document.createElement("div");
    line.className = "faint"; line.textContent = (f ? f(e.payload.input || {}) : e.payload.tool) + "…";
    el.appendChild(line);
  });
  window.addEventListener("hashchange", () => { if (!msgs.length) render(); });
  document.addEventListener("keydown", (e) => { if (e.ctrlKey && e.key.toLowerCase() === "j") { e.preventDefault(); toggleAsk(); } });
}

/** Open the panel and ask a question right away. */
export function askAbout(q) { toggleAsk(true); send(q); }
