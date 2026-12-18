<div align="center">

<img src="assets/icon-256.png" width="120" alt="CVEDeck" />

# CVEDeck — 七合一中文离线漏洞情报与红蓝演练终端

**43.7 万+ 全球公开漏洞情报 · Devox 实战武库 · 免 Key 本地 AI 深度研判 · 双通道攻防演练舱**

![platform](https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-0b0d10?style=flat-square)
![macos](https://img.shields.io/badge/macOS-Apple%20Silicon%20%26%20Intel-111111?style=flat-square&logo=apple)
![tauri](https://img.shields.io/badge/built%20with-Tauri%202%20%2B%20Rust-1db954?style=flat-square)
![license](https://img.shields.io/badge/license-MIT-1ed6c0?style=flat-square)

</div>

---

<p align="center"><img src="assets/screenshots/home.png" alt="CVEDeck home" width="100%"></p>

CVEDeck 基于 **Tauri 2 + Rust + SQLite WAL 只读连接池** 构建，采用类 Spotify 原生暗色音乐应用交互设计，将全球公开漏洞情报（NVD、CISA KEV、EPSS、Exploit-DB、Metasploit、Nuclei、GitHub PoC、OSV/GHSA、MITRE CWE/CAPEC/ATT&CK 与 Vulhub 靶场）与 **Devox 离线红蓝方法论武库**、**双轨缓存 AI 翻译/研判** 及 **CyberRange 攻防演练控制台** 融合为统一的跨平台桌面终端（原生支持 **macOS Apple Silicon / Intel**、**Windows 10/11** 与 **Linux**）。

> **仅限安全教学、CTF 竞赛与合法授权安全测试使用。**

---

## 安装下载（Releases 预编译安装包）

前往 [**GitHub Releases**](https://github.com/bin3102337163-del/CVEDeck/releases) 直接下载对应系统安装包：

| 操作系统 | 适用芯片架构 | 下载文件 |
| :--- | :--- | :--- |
| **macOS (Apple Silicon)** | M1 / M2 / M3 / M4 (`aarch64`) | `CVEDeck_*_aarch64.dmg` |
| **macOS (Intel)** | Intel Core (`x86_64`) | `CVEDeck_*_x64.dmg` |
| **Windows 10 / 11** | 64 位 (`x86_64`) | `CVEDeck_*_x64-setup.exe` 或 `*.msi` |
| **Linux** | Debian / Ubuntu / Kali / Fedora / 通用 | `*.deb` / `*.rpm` / `*.AppImage` |

### macOS 首次打开提示（Gatekeeper 放行）

由于开源安装包采用 Ad-hoc 本地签名（未绑定付费 Apple Developer ID 证书），在 macOS 上将 `CVEDeck.app` 拖入 `/Applications`（应用程序）后，首次启动前可在终端执行一行命令移除下载隔离标记：

```bash
xattr -cr /Applications/CVEDeck.app
open -a CVEDeck
```

---

## 核心模块一览

| 模块 | 核心能力 |
| :--- | :--- |
| **全球离线漏洞库** | 完整同步 NIST NVD（CVSS、CWE、CPE 受影响版本区间）、OSV / GitHub Advisory（17 大语言生态）、CISA KEV 在野利用清单与 FIRST EPSS 30 日利用概率曲线 |
| **利用代码与补丁溯源** | 内置 Exploit-DB 高亮源码阅读器、Metasploit 模块命令、Nuclei 扫描模板、GitHub PoC 索引、各版本修复方案与官方补丁提交定位 |
| **129 维分类与产品图谱** | 覆盖 CTF 全方向、45 类核心漏洞原理（RCE / SQLi / SSRF / 反序列化 / UAF 等）、43 种编程语言及主流软件精准版本号漏洞反查 |
| **Devox 实战武库（全中文）** | 离线内置 20 大漏洞排查专题与 23 项 OWASP/H1 实战测试技能，支持关联本地 `DevoxKnowledge`（6,246 份 HackerOne 赏金报告与 2.86 万条 GHSA 根因库） |
| **双轨 AI 剖析与永久译文缓存** | 支持 Anthropic / OpenAI / Gemini API Key 及免密钥只读沙箱 `local_agy` 通道；CVE 详情、H1 报告与根因卡片一键中文精译并永久写入本地 `enrich` 缓存 |
| **攻防演练舱 (`#/arena`)** | 支持本地 `127.0.0.1:18080` 与云端加密隧道 `127.0.0.1:18090` 双通道、模拟演练 vs 真实黑盒双分级、`observe` / `auto_reload` / `ai_soc` 三档蓝队研判、10 关企业靶场双向热补丁回归校验及 254 个白名单 Vulhub 靶机一键启停 |

---

## 从源码编译安装

```bash
git clone https://github.com/bin3102337163-del/CVEDeck.git && cd CVEDeck

# macOS (Apple Silicon / Intel) 或 Linux (Ubuntu / Debian / Kali / Arch / Fedora)
chmod +x install.sh
./install.sh
```

Windows 10 / 11 PowerShell：

```powershell
powershell -ExecutionPolicy Bypass -File install.ps1
```

命令行无头同步与检索：

```bash
cvedeck --sync                     # 后台增量同步漏洞订阅源
cvedeck --sync --full              # 全量重导 NVD 历史库
cvedeck --reindex                  # 重建分类、标题与 FTS5 全文检索索引
cvedeck --versions php php 8.1.2   # 终端秒查指定软件版本的受影响 CVE
```

---

## 快捷键与本地数据目录

- **快捷键**：`/` 或 `Cmd/Ctrl + K` 全局秒搜 · `Cmd/Ctrl + J` 呼出 AI 助手 · `Alt + ←/→` 前进后退
- **本地数据存储**（纯本地离线，API 密钥仅保存在本机）：
  - **macOS**：`~/Library/Application Support/io.github.hacker2025998.cvedeck/`
  - **Windows**：`%APPDATA%\io.github.hacker2025998.cvedeck\`
  - **Linux**：`~/.local/share/io.github.hacker2025998.cvedeck/`

---

## 数据源与开源许可

致敬上游项目 [HACKER2025998/cvedeck](https://github.com/HACKER2025998/cvedeck) 与 [fatkz/devox](https://github.com/fatkz/devox)。
情报源涵盖 NIST NVD · CISA KEV · FIRST EPSS · Exploit-DB · Rapid7 Metasploit · ProjectDiscovery nuclei-templates · nomi-sec PoC-in-GitHub · OSV.dev / GHSA · MITRE CWE / CAPEC / ATT&CK · CTID Mappings · Vulhub · cve.org。

本项目采用 [MIT License](LICENSE) 开源。
