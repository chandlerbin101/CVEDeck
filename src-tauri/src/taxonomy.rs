//! CVEDeck vulnerability taxonomy.
//!
//! Provides a curated catalogue of CTF / pentest categories (domains, bug
//! classes and languages) plus a signal-driven `classify` function that maps a
//! normalized CVE record onto the most relevant categories.
//!
//! Only the standard library and `serde` (derive) are used. All matching is
//! implemented with plain lowercase substring / word-boundary scanning.

#[derive(serde::Serialize, Clone, Copy)]
pub struct Category {
    /// kebab-case, unique, e.g. "pwn", "web", "lang-python", "sqli".
    pub slug: &'static str,
    /// display name, e.g. "Binary Exploitation", "Python".
    pub name: &'static str,
    /// exactly one of: "domain", "class", "lang".
    pub group: &'static str,
    /// <= 60 chars, punchy subtitle.
    pub tagline: &'static str,
    /// 2-4 sentences, expert: what it is + what CTF/pentest work looks like.
    pub description: &'static str,
    /// "lucide:<name>" or "si:<slug>" — guaranteed to resolve to an icon file.
    pub icon: &'static str,
    /// 0..360, used for gradient cover art; hues are spread so neighbours differ.
    pub hue: u16,
}

/// The full, ordered catalogue: domains, then bug classes, then languages.
pub fn categories() -> &'static [Category] {
    CATEGORIES
}

macro_rules! cat {
    ($slug:expr, $name:expr, $group:expr, $tag:expr, $icon:expr, $hue:expr, $desc:expr) => {
        Category { slug: $slug, name: $name, group: $group, tagline: $tag, icon: $icon, hue: $hue, description: $desc }
    };
}

static CATEGORIES: &[Category] = &[
    // ---------------------------------------------------------------- domains
    cat!("pwn", "二进制利用 (Pwn)", "domain", "劫持原生程序控制流",
        "lucide:binary", 8,
        "针对内存不安全原生程序的漏洞利用，旨在破坏程序状态并夺取执行控制权。核心在于构造畸形输入覆写返回地址、函数指针表或堆分配器元数据，再借 ROP/JOP 链或 `one_gadget` 拿到 Shell。这是 CTF 最具代表性的经典方向：通常会给出一份二进制程序与远程服务，主力工具为 pwntools 与调试器。"),
    cat!("web", "Web 安全", "domain", "攻破 HTTP 应用与接口",
        "lucide:globe", 205,
        "聚焦暴露在 HTTP 协议之上的 Web 应用、API 与服务端技术栈，涵盖注入、越权访问控制、SSRF 及业务逻辑缺陷等经由构造请求触发的漏洞。渗透测试与 CTF 实战通常围绕路由测绘、参数模糊测试展开，借助 Burp Suite、ffuf 与 nuclei 将原语串联为数据窃取或 RCE。"),
    cat!("crypto", "密码学", "domain", "击穿有缺陷的加密方案",
        "lucide:key-round", 46,
        "面向密码学原语及其误用的攻防：薄弱参数、伪随机缺陷、填充预言机（Padding Oracle）、Nonce 复用与自研土法加密。CTF 赛题往往给出密文、预言机或源码，要求还原密钥或明文。解题更依赖 SageMath、RsaCtfTool 与扎实的数论推演，而非现成利用脚本。"),
    cat!("reverse", "逆向工程", "domain", "从二进制中还原核心逻辑",
        "lucide:scan-search", 280,
        "通过静态与动态分析剖析已编译或混淆的程序代码，还原其业务算法、隐藏密钥或授权校验逻辑。工作涵盖反汇编、反编译与指令仿真，直至吃透算法以绕过或重写验证流程。核心工具包括 Ghidra、IDA Pro、radare2 与 angr。"),
    cat!("forensics", "电子取证", "domain", "从数字痕迹中还原真相",
        "lucide:microscope", 160,
        "从磁盘镜像、内存转储、网络流量包与系统日志中提取并解读关键证据。核心任务是重现事件全貌并挖掘隐匿产物，常涉及恢复已删文件或逐层剥离嵌套文件格式。主力工具为 Volatility、Autopsy、Wireshark 与 binwalk。"),
    cat!("misc", "杂项 (Misc)", "domain", "不落窠臼的综合谜题",
        "lucide:shapes", 0,
        "囊括难以归入单一传统分类的赛题与发现：脚本巧解、冷门编码格式、综合常识与胶水式挑战，同时也是分类器在缺乏强特征时的兜底归类。解法高度灵活，不拘泥于特定工具。"),
    cat!("osint", "开源情报 (OSINT)", "domain", "循公开线索追迹溯源",
        "lucide:eye", 190,
        "开源情报搜集与导致情报外泄的暴露面缺陷：用户枚举、文件元数据、公开存储桶与被索引的敏感凭据。CTF 题型常要求从零散公开蛛丝马迹中锁定特定人物、地点或账号；渗透实战中则对应外围信息收集与攻击面测绘。"),
    cat!("stego", "隐写分析", "domain", "解码藏匿于媒体中的暗语",
        "lucide:images", 320,
        "藏匿于图片、音频、视频或文档中的隐秘信息，以及处理这些媒体的解析器缺陷。赛题常将载荷埋在像素最低有效位（LSB）、元数据、频谱图或文件尾部附加数据中，亦常与 libpng、ImageMagick、ffmpeg 及 exiftool 解析漏洞交织；常用工具包括 zsteg、steghide 与 stegseek。"),
    cat!("mobile-android", "Android 安全", "domain", "剖析安卓应用与系统防线",
        "si:android", 120,
        "围绕安卓应用、运行时与系统底层的安全攻防：不安全本地存储、组件越权导出、Intent 滥用与 Native 层漏洞。实战流程通常涵盖 APK 反编译、审计 smali/Java 逻辑与运行时 Hook 注入，jadx、apktool、MobSF 与 Frida 是核心标配。"),
    cat!("mobile-ios", "iOS 安全", "domain", "剖析 iOS 应用与底层沙箱",
        "si:apple", 222,
        "聚焦 iOS/iPadOS 应用与系统平台安全：钥匙串（Keychain）误用、不安全 IPC 通信、WebKit 暴露面与沙箱缺陷。分析工作涉及 IPA 砸壳脱敏、逆向 Objective-C/Swift 二进制及使用 Frida/objection 动态插桩；越狱研究则深度关联 WebKit 与内核漏洞。"),
    cat!("hardware-iot", "硬件与物联网", "domain", "路由器、固件与嵌入式设备",
        "lucide:cpu", 25,
        "涵盖嵌入式设备、固件与消费级物联网终端：路由器、摄像头、NAS 及智能家居网关。高发漏洞集中在 Web 管理界面命令注入、硬编码凭据与未签名固件更新。工作流程包括用 binwalk/unblob 提取固件、仿真运行服务并审计交叉编译二进制。"),
    cat!("network", "网络服务", "domain", "网络协议与远程服务攻防",
        "lucide:network", 212,
        "面向各类网络服务与底层协议的漏洞：SMB、SSH、RDP、DNS、SNMP、FTP 等。目标往往是监听端口背后的协议解析逻辑，一旦失守即可触发崩溃、认证绕过或 RCE。通常以 Nmap NSE 脚本、Metasploit 与协议感知模糊测试作为切入点。"),
    cat!("cloud", "云安全", "domain", "AWS、Azure、GCP 与 SaaS",
        "lucide:cloud", 200,
        "针对公有云平台与 SaaS 服务的错误配置与权限滥用：过度授权的 IAM 策略、公网暴露存储桶、元数据 SSRF 与令牌窃取。实战往往以单枚凭据或角色为跳板，在云上托管服务间横向扩展。主力工具包括 Pacu、ScoutSuite、Prowler 与各云厂商 CLI。"),
    cat!("active-directory", "Active Directory 域安全", "domain", "接管 Windows 域控权限",
        "lucide:user-cog", 216,
        "面向 Windows 企业域环境的纵深攻防：Kerberos、NTLM、AD CS 证书服务、委派机制与 Exchange。目标是从初始立足点一路晋升至域管（Domain Admin），经典手法涵盖中继攻击、票据爆破（Kerberoasting）、强制认证与证书模板滥用。核心兵器谱为 BloodHound、Impacket、Certipy、Rubeus 与 NetExec。"),
    cat!("windows-privesc", "Windows 权限提升", "domain", "从普通用户迈向 SYSTEM",
        "lucide:app-window", 228,
        "在 Windows 主机上由低权限用户本地提权至管理员或 SYSTEM。常见路径包括服务与 DLL 劫持、未加引号的服务路径、令牌模拟以及存在漏洞的内核驱动。通常借助 WinPEAS、PrivescCheck、Seatbelt 并对照 LOLBAS 查漏补缺。"),
    cat!("linux-privesc", "Linux 权限提升", "domain", "从普通 Shell 夺取 root",
        "si:linux", 40,
        "在 Linux/Unix 主机上由普通用户 Shell 本地提权至 root。经典突破口包括 SUID 可执行文件、sudo 配置疏漏、可写路径劫持、Linux Capabilities 越权与定时任务（cron）滥用。常配合 LinPEAS、pspy、GTFOBins 以及内核提权利用一举拿下。"),
    cat!("kernel", "内核利用", "domain", "穿透操作系统最深层核心",
        "lucide:microchip", 15,
        "针对操作系统内核代码的漏洞利用，覆盖用户态可触达的驱动程序、系统调用与核心子系统。漏洞多为内存破坏或逻辑缺陷，可直接换取 Ring-0 执行权或本地提权。CTF 往往提供自定义内核模块与镜像，考验堆布局（Heap Grooming）、绕过 KASLR 与内核态 ROP 构造功底。"),
    cat!("blockchain", "区块链安全", "domain", "智能合约与链上资产攻防",
        "si:ethereum", 232,
        "面向智能合约、公链节点与加密钱包的安全审计：重入攻击、权限校验缺失、预言机价格操纵与私钥管理缺陷。CTF 题目通常部署一份存在漏洞的链上合约，要求掏空资金池或接管控制权。核心工具为 Foundry、Slither、Mythril 与 Echidna。"),
    cat!("ai-ml", "AI / 机器学习安全", "domain", "大模型应用与 ML 流水线",
        "lucide:brain-circuit", 292,
        "聚焦机器学习系统与大语言模型（LLM）应用的安全隐患：提示词注入（Prompt Injection）、不安全模型反序列化、智能体工具调用滥用与训练数据泄露。攻击手法涵盖越狱诱导模型越权调用工具，乃至加载恶意 Pickle 模型文件触发 RCE。常用测试工具包括 garak、promptfoo 及手工构造载荷。"),
    cat!("containers", "容器安全", "domain", "Docker、Kubernetes 与容器逃逸",
        "si:docker", 196,
        "面向容器运行时与编排平台的安全攻防：Docker、containerd、runc 与 Kubernetes。典型漏洞允许攻击者借危险挂载、特权 Capabilities 或未鉴权 API 实现宿主机逃逸与集群横向移动。常用辅助工具包括 kube-hunter、Trivy、deepce 与 CDK。"),
    cat!("wireless", "无线与射频安全", "domain", "Wi-Fi、蓝牙与无线电协议",
        "lucide:wifi", 185,
        "经由无线电链路发起的攻防测试：Wi-Fi、蓝牙、Zigbee 及自定义射频协议。涵盖握手包捕获与离线破解、钓鱼热点（Rogue AP）、BLE 协议滥用与基于 SDR 的协议逆向。典型工具链包括 aircrack-ng、bettercap 与各类 SDR 套件。"),
    cat!("ics-scada", "工控安全 (ICS/SCADA)", "domain", "工业控制系统与 OT 网络",
        "lucide:factory", 30,
        "面向工业控制系统与运营技术（OT）网络的安全评估：PLC、人机界面（HMI）及 Modbus、S7 等工控协议。漏洞常体现为未鉴权指令下发、脆弱明文协议与易崩溃固件，往往伴随现实物理安全风险。实战融合网络流量剖析、协议模糊测试与专用工控工具。"),
    cat!("browser", "浏览器利用", "domain", "渲染引擎、JIT 与沙箱逃逸",
        "lucide:panel-top", 262,
        "针对主流浏览器内核及其 JavaScript JIT 引擎（V8、SpiderMonkey、JavaScriptCore）与 DOM/渲染进程的漏洞利用。常见突破口为类型混淆或 UAF，借此构造 `addrof`/`fakeobj` 原语实现任意地址读写，再串联渲染器沙箱逃逸。与二进制 Pwn 和逆向工程高度交融。"),
    cat!("supply-chain", "软件供应链", "domain", "依赖包、CI/CD 与构建链路",
        "lucide:package", 35,
        "针对软件交付供应链的投毒与渗透：恶意或仿冒依赖包（Typosquatting）、依赖混淆、CI/CD 流水线投毒与构建系统沦陷。恶意载荷搭上可信分发渠道顺流而下波及所有下游用户。防御与研判常用 osv-scanner、Dependabot 与制品库溯源。"),
    cat!("vpn-edge", "VPN 与边界设备", "domain", "KEV 榜首常客：外网网关设施",
        "lucide:shield-alert", 352,
        "直面公网的安全与网络边界设备：Fortinet、Ivanti、Citrix、Palo Alto、SonicWall、F5 与 Cisco ASA。此类设备在 CISA KEV 在野利用榜单中占据极高比重，常见致命伤为管理平面的未授权路径穿越或 RCE——单点失守即意味着整个企业外网防线洞开。"),
    cat!("telecom", "通信与移动网络", "domain", "5G、LTE、VoIP 与核心信令网",
        "lucide:radio-tower", 190,
        "电信基础设施与移动通信协议安全：4G/5G 核心网与基站、IMS 与 VoIP（SIP/RTP）、SS7/Diameter/GTP 信令网、手机基带固件及 SIM/eSIM。缺陷跨越基带与 SIP 协议栈内存破坏，乃至核心网网元未授权控制。实战结合协议模糊测试、SDR 实验环境（srsRAN、Open5GS）与 Wireshark 解析器。"),
    cat!("devsecops", "DevSecOps 与 CI/CD", "domain", "交付流水线、IaC 与凭据安全",
        "lucide:workflow", 96,
        "聚焦软件交付流水线本身的安全防线：CI/CD 调度服务器与 Runner、GitHub Actions / GitLab CI、基础设施即代码（IaC）、制品库与密钥托管。典型风险包括恶意流水线执行、不可信输入导致的脚本注入、令牌泄漏与过高权限的构建节点。常用工具：gitleaks、trufflehog、semgrep、Trivy 与 checkov。"),
    cat!("malware", "恶意代码分析", "domain", "解剖木马、勒索与投毒载荷",
        "lucide:biohazard", 350,
        "对恶意软件与后门组件进行深度逆向剖析：释放器、加载器、远控木马（RAT）、勒索病毒与投毒依赖包。工作流程融合静态初筛（字符串、导入表、YARA 规则）、沙箱动态引爆与调试器脱壳，以提取配置、C2 节点与失陷指标（IOC）。CTF 恶意代码题通常给出样本或内存镜像，常用 Ghidra、x64dbg、FLARE-VM、CAPA 与 YARA。"),
    cat!("firmware", "固件与嵌入式", "domain", "提取、仿真并攻破设备固件",
        "lucide:cpu", 30,
        "烧录在路由器、摄像头、基板管理控制器（BMC）、PLC 与启动链中的底层软件安全：UEFI、引导程序、RTOS 镜像与厂商 Web 面板。实战需先获取固件（官方下载、SPI 闪存提取或 UART/JTAG 调试口），以 binwalk 解包后用 QEMU/FirmAE 仿真运行，挖掘命令注入、硬编码密钥与内存漏洞。"),
    cat!("automotive", "车联网安全", "domain", "智能网联汽车、CAN 总线与 ECU",
        "lucide:car", 20,
        "智能网联汽车攻防：车载信息娱乐主机（IVI）、远程信息处理器（T-Box）、电控单元（ECU）、无钥匙进入系统以及串联整车的 CAN/UDS 诊断协议。典型隐患涵盖未授权诊断服务、蓝牙/Wi-Fi 协议栈内存破坏与远程车控接管。练手常用 ICSim、SocketCAN（can-utils）及 Car Hacking Village 赛题。"),
    cat!("game-hacking", "游戏安全与逆向", "domain", "外挂对抗、反作弊与游戏引擎",
        "lucide:gamepad-2", 300,
        "围绕游戏客户端、服务端与引擎的攻防对抗：内存篡改、网络封包操纵、存档校验绕过，以及沦为内核提权跳板的反作弊驱动程序（BYOVD）。收录 CVE 覆盖主流引擎（Unreal、Source）、游戏启动器与存在漏洞的反作弊驱动。CTF 游戏题常需用 dnSpy、Cheat Engine 或 Frida 修改 Unity/Godot 逻辑以解锁 Flag。"),
    cat!("macos", "macOS 安全", "domain", "TCC、应用沙箱与 XNU 内核",
        "si:apple", 210,
        "macOS 平台专属漏洞研究：TCC 隐私权限绕过、Gatekeeper 与公证机制绕过、应用沙箱逃逸、XPC 特权服务滥用及 XNU 内核缺陷。完整利用链往往以用户态逻辑缺陷撬动特权助手或内核原语。核心工具：Hopper/Ghidra、lldb、Frida 与 Objective-See 套件。"),
    cat!("api-security", "API 安全", "domain", "REST、GraphQL 与 gRPC 接口",
        "lucide:plug", 175,
        "针对机器间交互接口的典型缺陷，紧扣 OWASP API Top 10：对象级/功能级越权（BOLA/BFLA）、批量赋值、敏感数据过度暴露、GraphQL 内省与批处理滥用以及限流缺失。测试重在还原接口契约（OpenAPI、内省查询），再用 Burp Suite、Postman、graphql-cop 与 Kiterunner 重放变异请求。"),
    cat!("radio-sdr", "软件无线电 (SDR)", "domain", "Sub-GHz、RFID、蓝牙与卫星信号",
        "lucide:radio", 260,
        "经典 Wi-Fi 之外的广义无线电链路攻防：Sub-GHz 遥控与车库门（重放与滚码破解）、RFID/NFC 门禁卡、低功耗蓝牙（BLE）、Zigbee/Z-Wave、LoRa、GPS 欺骗与卫星下行信号。CTF 射频题常给出 IQ 采样文件供 GNU Radio、URH 或 inspectrum 解调；硬件实战标配 HackRF、Flipper Zero 与 Proxmark3。"),
    cat!("side-channel", "侧信道攻击", "domain", "借时序与硬件微架构窃取机密",
        "lucide:activity", 120,
        "不依赖传统逻辑错误，而是从物理与微架构可观测行为中窃取机密：响应时间差、缓存攻击（Flush+Reload、Prime+Probe）、推测执行漏洞（Spectre、Meltdown、Downfall）、功耗与电磁分析，以及故障注入（电压毛刺、Rowhammer）。CTF 常见口令时序预言机、AES 功耗曲线还原（ChipWhisperer）与缓存计时谜题。"),
    cat!("space", "航天与卫星安全", "domain", "地面站、立方星与测控遥测",
        "lucide:satellite", 230,
        "航天器与卫星系统安全：卫星测控与遥测链路、地面测控软件、星载飞行软件框架（NASA cFS、F Prime）及 CCSDS 空间通信协议。漏洞涵盖未鉴权遥控指令与星载软件内存缺陷。Hack-A-Sat 等赛题深度融合射频、逆向工程与轨道力学。"),
    cat!("databases", "数据库安全", "domain", "数据库引擎与存储系统漏洞",
        "lucide:database", 172,
        "数据库引擎与数据存储系统自身的安全漏洞：MySQL、PostgreSQL、MongoDB、Redis、Oracle 与 SQLite。缺陷涵盖认证绕过、危险内置函数、反序列化及原生引擎内存破坏——区别于上层业务应用引发的 SQL 注入。"),
    cat!("cms", "CMS 与插件生态", "domain", "WordPress、Drupal、Joomla 等",
        "si:wordpress", 206,
        "内容管理系统及其庞大的第三方插件与主题生态（WordPress、Drupal、Joomla 等）。平台核心通常久经加固，绝大多数真实高危漏洞潜藏在海量第三方插件与主题之中，构成了 PHP Web 漏洞（SQLi、XSS、文件上传与认证绕过）的密集高发区。"),
    cat!("virtualization", "虚拟化安全", "domain", "虚拟机监控器与宿主机逃逸",
        "lucide:server-cog", 244,
        "聚焦虚拟机监控器（Hypervisor）与仿真器安全：VMware ESXi/Workstation、Hyper-V、VirtualBox 与 QEMU。终极战果是借虚拟设备模型或共享组件漏洞实现虚拟机逃逸（Guest-to-Host Escape），要求深厚的设备仿真理解与底层内存利用功底。"),
    cat!("email", "邮件系统安全", "domain", "邮件传输代理与 Webmail 客户端",
        "lucide:mail", 155,
        "覆盖邮件传输代理（MTA）与邮件客户端：Exim、Postfix、Sendmail、Zimbra、Roundcube 与 Microsoft Exchange。漏洞跨度从邮件解析时的未授权 RCE，到邮件头注入与 Webmail 存储型 XSS；历史上屡次诞生具备蠕虫传播威力的公网高危漏洞。"),

    // ---------------------------------------------------------------- classes
    cat!("nosql-injection", "NoSQL 注入", "class", "向文档数据库偷渡查询操作符",
        "lucide:braces", 140,
        "向 NoSQL 查询语法注入恶意操作符，常见于经由 JSON 请求体或 `param[$ne]=` 查询参数偷渡 MongoDB 操作符（`$ne`、`$gt`、`$regex`、`$where`）。可直接绕过认证、借正则预言机盲注窃取数据，甚至通过 `$where` 或服务端 JS 执行代码。常用 Burp 与 nosqlmap 探测，根治须依靠严格 Schema 校验与强类型查询。"),
    cat!("ldap-injection", "LDAP 与 XPath 注入", "class", "篡改目录服务与 XML 查询语义",
        "lucide:folder-tree", 150,
        "将未净化的用户输入直接拼接进 LDAP 过滤器或 XPath 表达式，使攻击者得以改写查询逻辑：例如利用 `*)(uid=*))(|(uid=*` 绕过登录，或借布尔盲注逐位提取目录属性。常见于企业单点登录门户与 XML 后端系统。修复须严格遵循 RFC 4515 转义规则并使用参数化 XPath。"),
    cat!("jwt-oauth", "JWT / OAuth / SSO 缺陷", "class", "伪造令牌，劫持身份认证",
        "lucide:ticket", 40,
        "身份令牌与联邦认证体系中的逻辑失守：JWT `alg:none` 或 RS256→HS256 算法混淆、弱 HMAC 密钥、`kid`/`jku` 头注入、OAuth `redirect_uri` 与 `state` 校验缺陷、SAML 签名包裹以及缺少 `aud` 校验。直接后果是账号接管或伪造管理员会话。主力工具：jwt_tool、hashcat 16500 模式、Burp JWT Editor 与 SAML Raider。"),
    cat!("cache-poisoning", "Web 缓存投毒与欺骗", "class", "借 CDN 之手向全站投递载荷",
        "lucide:layers", 195,
        "滥用用户与源站之间的代理/CDN 缓存机制：利用未纳入缓存键的请求头（如 `X-Forwarded-Host`）将恶意内容写入缓存响应、实施参数隐匿（Parameter Cloaking），或借缓存欺骗把受害者私密页面固化在静态路径下。单次请求即可毒害全站访客。常用 Param Miner 与 PortSwigger 经典技术探测。"),
    cat!("crlf-injection", "CRLF 与请求头注入", "class", "拆分 HTTP 响应，注入任意头字段",
        "lucide:corner-down-left", 185,
        "向 HTTP 响应头、系统日志或 SMTP 指令中注入回车换行序列（`%0d%0a`），进而引发 HTTP 响应拆分、任意植入 Cookie、借注入响应体触发 XSS、伪造日志或邮件头注入。检测时重点对重定向目标及回显到响应头的参数进行多编码 CRLF 模糊测试。"),
    cat!("clickjacking-cors", "CORS 配置缺陷与点击劫持", "class", "突破浏览器同源与交互信任边界",
        "lucide:mouse-pointer-click", 215,
        "跨域与页面嵌套策略配置失当：CORS 无条件反射任意 `Origin` 且允许携带凭据、信任 `null` 源或仅做宽松后缀匹配，以及页面未设置 `X-Frame-Options` / `frame-ancestors` 防护。攻击者可跨域窃取带身份认证的 API 响应，或诱骗用户点击伪装界面。借助 Burp 构造恶意 Origin 头及嵌套 PoC 即可验证。"),
    cat!("redos", "正则拒绝服务 (ReDoS)", "class", "诱发正则表达式灾难性回溯",
        "lucide:repeat", 30,
        "包含嵌套或重叠量词的正则表达式（如 `(a+)+$`）在遭遇特定畸形输入时会触发指数级回溯，单个请求即可打满一颗 CPU 核心。在 npm 与 PyPI 数据校验库中极为高发。可用 regexploit 或 recheck 排查风险规则，根本方案是改用线性时间引擎（RE2）或重写正则。"),
    cat!("mass-assignment", "批量赋值与业务逻辑漏洞", "class", "越权篡改不该开放的内部字段",
        "lucide:list-checks", 70,
        "开发框架将请求参数直接自动绑定至数据模型，致使攻击者得以额外提交 `isAdmin`、`role` 或 `balance` 等敏感字段；同类业务逻辑漏洞还包括负数金额、跳过关键步骤与优惠券重复核销。这类漏洞没有固定载荷特征，唯有细读响应中的隐藏字段并构造额外参数重放测试方能捕获。"),
    cat!("dll-hijacking", "DLL 与二进制劫持", "class", "诱使高权进程加载恶意动态库",
        "lucide:file-cog", 220,
        "特权程序从攻击者可写的路径加载动态链接库或可执行文件：涵盖 Windows DLL 搜索顺序劫持、幽灵 DLL、未加引号的服务路径、可写 `PATH` 目录，以及 Linux 下的 `LD_PRELOAD`/RPATH 与 macOS 下的 dylib 劫持。常用于本地提权与持久化驻留，排查工具包括 Procmon、PrivescCheck、WinPEAS 与 LinPEAS。"),
    cat!("symlink", "符号链接跟随与 TOCTOU", "class", "在文件系统竞态窗口中偷梁换柱",
        "lucide:link-2", 100,
        "高权限代码盲目跟随攻击者可控的符号链接、硬链接或目录联接点，或者在“检查文件”与“操作文件”之间存在时间窗口。经典战果包括覆写 `/etc/shadow` 或系统 DLL、读取仅 root 可见文件，以及借安装程序与杀软引擎提权。实战常用 Windows symboliclink-testing-tools 与 Linux inotify 竞态脚本。"),
    cat!("insecure-randomness", "不安全随机数", "class", "精准预测本应不可预测的秘钥",
        "lucide:dices", 55,
        "安全令牌、会话密钥或一次性随机数由可预测伪随机源生成：如 `Math.random`、以时间戳为种子的 `rand()`、可反推内部状态的梅森旋转算法（MT19937），以及过短或复用的 IV。攻击者借此可精准推算密码重置令牌、Session ID 或密钥。CTF 经典套路包括收集 624 个输出还原 MT19937 状态与爆破时间戳种子。"),
    cat!("sqli", "SQL 注入", "class", "向数据库查询语句注入恶意指令",
        "lucide:database-zap", 176,
        "将不可信用户输入直接拼接进 SQL 语句，导致攻击者能够改写查询结构。危害涵盖认证绕过、整库拖库，在部分数据库引擎下甚至可读写文件或直通 RCE。常用 sqlmap 自动化检测，或手工构造联合查询（UNION）、布尔盲注与时间盲注载荷。"),
    cat!("xss", "跨站脚本 (XSS)", "class", "在受害者会话上下文中执行脚本",
        "lucide:braces", 300,
        "攻击者可控数据未经恰当编码便反射或存储至页面，在受害者浏览器上下文中作为脚本执行。可实现会话劫持、代为发起敏感请求与界面钓鱼篡改。常用 dalfox 或 XSStrike 辅助挖掘，并针对 DOM 型、反射型与存储型输出点精准利用。"),
    cat!("csrf", "跨站请求伪造 (CSRF)", "class", "诱骗已登录用户执行非自愿操作",
        "lucide:refresh-cw", 310,
        "诱使受害者浏览器在携带合法登录态的情况下，向目标站点发送修改状态的请求，而服务端未对有效的防伪令牌（Anti-CSRF Token）进行校验。可导致账号绑定被改、权限变更或配置篡改。审计重点在于检查令牌是否存在、是否与会话强绑定以及 Cookie 的 `SameSite` 属性。"),
    cat!("ssrf", "服务端请求伪造 (SSRF)", "class", "驱使服务端代为探测内网与元数据",
        "lucide:waypoints", 198,
        "诱导服务端向攻击者指定的目标发起网络请求，从而触及原本隔离的内网服务或云主机元数据接口——经典打法即访问 `169.254.169.254` IMDS 窃取临时云凭据。常配合 interactsh 盲打外带、Gopherus 构造协议载荷以及 URL 解析器差异绕过白名单。"),
    cat!("xxe", "XML 外部实体注入 (XXE)", "class", "滥用 XML 实体解析窃取文件或内网探测",
        "lucide:file-code", 148,
        "配置宽松的 XML 解析器允许展开攻击者声明的外部实体，由此引发本地文件读取、SSRF，特定场景下甚至触发 RCE 或拒绝服务（Billion Laughs）。无回显场景下可借带外（OOB）DTD 将敏感内容外带至攻击者服务器。主力手法为 XXEinjector 与手工 DOCTYPE 载荷。"),
    cat!("ssti", "服务端模板注入 (SSTI)", "class", "突破模板引擎沙箱直抵代码执行",
        "lucide:code-2", 286,
        "用户输入被直接当作服务端模板代码求值（如 Jinja2、Freemarker、Velocity、Twig），使攻击者得以逃逸模板上下文，借语言运行时内置对象实现从敏感信息泄露到完整 RCE 的跃升。SSTImap 与 tplmap 可高效自动化识别引擎并构造逃逸链。"),
    cat!("deserialization", "不安全反序列化", "class", "武器化对象图与 Gadget 利用链",
        "lucide:package-open", 40,
        "程序对不可信的序列化字节流执行反序列化还原，触发类路径中潜藏的魔术方法与利用链（Gadget Chain），最终落点于任意代码执行。高发于 Java、.NET、PHP 与 Python Pickle 生态，ysoserial、ysoserial.net、phpggc 与 marshalsec 是必备载荷生成器。"),
    cat!("command-injection", "系统命令注入", "class", "向 Shell 解释器偷渡系统命令",
        "lucide:terminal", 5,
        "外部输入未经严格过滤即传入 Shell 或系统命令解释器，令攻击者得以拼接或篡改操作系统命令，堪称通往主机 RCE 最直接的路径。commix 可自动化探测；手工测试重在运用命令分隔符、反引号/子命令替换以及无回显带外（OOB）回连验证。"),
    cat!("code-injection", "代码注入", "class", "向 eval、OGNL 或表达式语言注入代码",
        "lucide:square-code", 20,
        "外部输入被直接交给解释器或表达式引擎当作代码求值，例如 `eval`、OGNL、EL/SpEL 或动态模块加载。与系统命令注入不同，它直接运行于应用运行时内部——Log4Shell/JNDI 与 Apache Struts OGNL 均是教科书级范例。"),
    cat!("path-traversal", "路径穿越", "class", "跳出限定目录，任意读写文件",
        "lucide:folder-tree", 55,
        "文件路径参数校验不足，令攻击者得以突破预期根目录访问任意系统文件（涵盖本地文件包含 LFI 与远程文件包含 RFI）。轻则窃取密钥与源码，重则借日志投毒或包含恶意文件升级为 RCE。经典绕过手段包括 `../` 变形、多重编码与空字节截断。"),
    cat!("file-upload", "任意文件上传", "class", "落地恶意脚本或覆盖关键文件",
        "lucide:file-up", 62,
        "文件上传接口未严格限制危险文件类型或存储位置，导致攻击者得以落地 WebShell 或覆写系统关键文件——往往是 Web 服务器上通往 RCE 最短的捷径。利用技巧围绕后缀名绕过、MIME 类型伪造、文件头魔数欺骗与目录穿越展开。"),
    cat!("auth-bypass", "认证绕过", "class", "无需合法凭据径直登堂入室",
        "lucide:lock-open", 345,
        "身份认证环节存在缺陷，令攻击者无需有效凭据即可冒充合法身份：包括权限检查遗漏、逻辑漏洞、令牌伪造、默认口令以及会话处理失当与 MFA 绕过。直接结果是在未认证（Pre-Auth）状态下侵入受保护功能。"),
    cat!("idor", "越权访问控制 (IDOR)", "class", "触达本不该有权限访问的对象与功能",
        "lucide:user-x", 330,
        "系统未在对象级或功能级严格落实现有授权策略，使攻击者得以越权访问他人数据或执行高权操作——最典型手法即篡改请求中的对象标识（IDOR），亦涵盖功能级权限缺失与强制浏览。测试核心在于遍历标识符并检验跨租户隔离。"),
    cat!("open-redirect", "开放重定向", "class", "将可信站点跳转劫持至恶意域名",
        "lucide:route", 194,
        "服务端直接信任未经校验的用户输入作为跳转目标，将访客导向攻击者控制的域名。既可用于高仿真钓鱼，更是 OAuth 令牌窃取与绕过 SSRF 白名单的关键跳板。测试重点聚焦 `return`/`next`/`url` 参数与各类重定向请求头。"),
    cat!("prototype-pollution", "原型链污染", "class", "污染 Object.prototype 波及全局对象",
        "lucide:git-merge", 296,
        "JavaScript 的递归合并或属性赋值逻辑疏于过滤特殊键名，使攻击者得以改写 `Object.prototype`，向所有对象注入全局继承属性。危害从拒绝服务延伸至权限绕过、客户端 XSS，在 Node.js 中更能串联 Gadget 实现 RCE。载荷常瞄准 `__proto__`、`constructor` 与 `prototype`。"),
    cat!("request-smuggling", "HTTP 请求走私", "class", "利用前后端解析分歧夹带隐藏请求",
        "lucide:split", 210,
        "前端反代/负载均衡器与后端应用服务器对 HTTP 请求边界的理解出现分歧（`Content-Length` 与 `Transfer-Encoding` 冲突），令攻击者得以在正常请求中暗藏第二条请求。可引发缓存投毒、劫持他人会话请求及绕过网关鉴权。常借 Burp Smuggler 探测 CL.TE / TE.CL / TE.TE 变体。"),
    cat!("buffer-overflow", "缓冲区溢出", "class", "写穿栈或堆边界，覆写关键控制数据",
        "lucide:memory-stick", 10,
        "写入数据越过缓冲区预设边界，破坏栈或堆上相邻内存，进而覆写返回地址、函数指针或分配器元数据——通向原生代码执行的最经典路径。实战依托模式串定位偏移、构造 ROP 链与堆布局技巧，主力工具为 pwntools 与 GDB/GEF。"),
    cat!("use-after-free", "释放后重用 (UAF)", "class", "借悬垂指针接管已释放内存对象",
        "lucide:recycle", 14,
        "程序在释放一块内存后仍继续沿用其悬垂指针；若攻击者成功重新申请并占位该内存槽位，即可完全掌控陈旧对象的数据与虚表。这是浏览器与操作系统内核的头号杀手级漏洞，常直接转化为类型混淆与任意地址读写。利用核心在于精准堆风水（Heap Grooming）。"),
    cat!("double-free", "双重释放 (Double Free)", "class", "重复释放同一内存块破坏分配器结构",
        "lucide:copy-x", 18,
        "同一块堆内存被连续释放两次，导致分配器空闲链表结构损坏，从而分配出彼此重叠的内存区域。在 glibc 下可借此发动 tcache 或 fastbin poisoning，换取任意地址写原语，是 Pwn 堆利用赛题的常青核心技法。"),
    cat!("integer-overflow", "整数溢出", "class", "算术回绕酿成越界与分配不足",
        "lucide:calculator", 48,
        "整数运算超出数据类型表数范围发生回绕，产出一个极小或为负的长度与索引值。它往往是分配过小缓冲区、继而诱发严重堆溢出的导火索。代码审计应紧盯内存申请长度计算与循环边界算术。"),
    cat!("format-string", "格式化字符串漏洞", "class", "借失控格式符实现任意内存读写",
        "lucide:percent", 52,
        "将攻击者可控的输入直接当作 `printf` 系列函数的格式化模板，敞开 `%x`/`%s` 任意内存泄露与 `%n` 任意地址写入的通道。既可泄出栈金丝雀（Canary）与 libc 基址，又能直接改写 GOT 表劫持程序流，堪称 CTF 最具威力的经典原语之一。"),
    cat!("type-confusion", "类型混淆", "class", "移花接木，错把甲类型当乙类型解析",
        "lucide:shuffle", 275,
        "程序以错误的数据类型解读某个对象，致使字段偏移错位、边界校验形同虚设。在浏览器 JavaScript JIT 引擎中，它往往一步到位产出 `addrof`/`fakeobj` 与任意内存读写，稳居浏览器与语言运行时高阶利用之巅。"),
    cat!("out-of-bounds", "越界读写 (OOB)", "class", "越过缓冲区边界窃密或篡改内存",
        "lucide:scan-line", 12,
        "数组索引或指针跨越了分配内存的合法边界进行读取或写入。越界读可泄出相邻敏感内存（如著名的 Heartbleed 心脏出血）；越界写则直接破坏毗邻对象以劫持控制流。根源多在于原生代码中缺失或有缺陷的边界检查。"),
    cat!("race-condition", "条件竞争 / TOCTOU", "class", "抢占并发操作间隙制造非法状态",
        "lucide:timer", 260,
        "程序行为取决于并发执行的微妙时序，攻击者通过在操作间隙穿插请求将系统推入非法状态。典型形态包括文件系统“检查时与使用时不一致（TOCTOU）”以及内核双取（Double Fetch）漏洞。利用重在反复高频轰击狭窄时间窗口，常配合文件系统或信号技巧拉宽窗口。"),
    cat!("null-deref", "空指针解引用", "class", "访问空地址引发崩溃或内核异常",
        "lucide:circle-slash", 230,
        "代码未判空便直接解引用可能为 `NULL` 的指针，通常导致进程崩溃引发拒绝服务；在允许映射零页内存的旧环境或内核上下文中，偶有可转化为提权利用之机。审计应重点追踪未校验的返回值与可选指针字段。"),
    cat!("memory-leak", "内存泄漏", "class", "内存只申不释，逐步耗尽系统资源",
        "lucide:droplet", 165,
        "已分配的内存未能按预期释放，致使长期运行或受攻击者高频触发的逻辑不断吞噬内存，最终拖垮服务可用性。相较于控制流劫持，它更偏重稳定性与抗 DoS 风险，常用 Valgrind、AddressSanitizer 与持续压测定位。"),
    cat!("info-disclosure", "敏感信息泄露", "class", "暴露本应隐秘的凭据、路径或数据",
        "lucide:file-search", 184,
        "敏感信息经由报错堆栈、冗长响应、调试输出、公开日志或可预测接口意外暴露，涵盖内部物理路径、源码片段、系统凭据与个人隐私数据。在实战链条中，它往往是撬动更致命攻击的第一块拼图。"),
    cat!("hardcoded-creds", "硬编码 / 默认凭据", "class", "直接写死在代码或固件里的后门钥匙",
        "lucide:key", 44,
        "账号口令、API 密钥或加密私钥被直接写死在源码与固件中，或出厂即采用无法修改的默认凭据——凡拿到二进制或同类设备者皆可长驱直入。常见挖掘方式包括提取字符串、反编译固件以及核对默认口令字典。"),
    cat!("weak-crypto", "弱加密算法", "class", "算法陈旧、配置失当或熵源匮乏",
        "lucide:key-square", 46,
        "选用已被攻破或配置不当的密码学方案：过时的加密与哈希算法、ECB 分组模式、随机熵不足、静态 IV/盐值，以及形同虚设的签名验证。会导致密文被破译、签名被伪造或令牌可预测。审计聚焦算法选型、工作模式及密钥/Nonce 生命周期。"),
    cat!("cert-validation", "证书校验不当", "class", "轻信伪造证书，门户洞开于中间人",
        "lucide:file-key-2", 52,
        "TLS/X.509 证书验证缺失或存在疏漏：跳过签名校验、不核对主机域名或盲目信任自签名证书链，令本应加密的通信彻底暴露于中间人劫持（MITM）之下。排查关键在于审阅客户端信任库配置与自定义校验回调。"),
    cat!("dos", "拒绝服务 (DoS)", "class", "耗尽资源或触发崩溃，令目标瘫痪",
        "lucide:bomb", 358,
        "缺陷允许攻击者耗尽计算/内存资源或触发进程崩溃，使正常用户无法获得服务。诱因涵盖无限制内存分配、算法复杂度退化（如 ReDoS）、无限递归与可触达断言。此分类侧重危害结果，用于归档以可用性破坏为主的漏洞。"),
    cat!("privesc", "权限提升", "class", "突破权限边界，攫取更高系统特权",
        "lucide:arrow-up-from-line", 340,
        "攻击者借缺陷获得超出自身授权的能力边界：从普通用户跃升至 root/SYSTEM，或由低权业务角色晋升为高权管理员。该结果分类横跨操作系统、业务应用与容器环境，通常是拿下初始入口后的核心第二阶段。"),
    cat!("rce", "远程代码执行 (RCE)", "class", "隔空在目标主机上执行任意代码",
        "lucide:skull", 355,
        "攻击者得以在目标主机上执行任意代码的最高危影响类别，往往可远程且无需身份认证直接触发。它是注入、反序列化与内存破坏等诸多底层缺陷所能抵达的终极危害，用于标注漏洞的最终杀伤力而非具体成因。"),
    cat!("sandbox-escape", "沙箱逃逸", "class", "冲破隔离牢笼，直达宿主机上下文",
        "lucide:box", 250,
        "恶意代码突破旨在约束其行为的隔离边界：虚拟机、容器、浏览器渲染进程、脚本解释器沙箱或 seccomp 限制，从而由受限环境跃升至宿主机或更高信任域。它是浏览器、虚拟化与容器安全攻防的皇冠明珠。"),
    cat!("injection-other", "其他注入类漏洞", "class", "LDAP、XML、日志与协议头注入",
        "lucide:syringe", 140,
        "归集常见 Web 注入之外、面向其他解释器与协议的注入缺陷：LDAP、XPath、NoSQL、CRLF/响应头、日志与邮件协议注入。攻击者借输入篡改查询或报文结构以绕过控制或伪造内容，虽频次略低但实战威力不容小觑。"),

    // ------------------------------------------------------------- languages
    cat!("lang-c", "C 语言", "lang", "内存不安全的底层基石",
        "si:c", 200,
        "由 C 语言编写的漏洞代码——操作系统内核、网络守护进程与嵌入式固件的绝对主力。全手动内存管理使其成为缓冲区溢出、UAF 与格式化字符串漏洞的头号策源地，也是绝大多数 CTF Pwn 赛题的编译源语言。"),
    cat!("lang-cpp", "C++", "lang", "极致原生性能与高危内存陷阱",
        "si:cplusplus", 212,
        "由 C++ 编写的漏洞代码，驱动着现代浏览器、游戏引擎与高性能服务端。在 C 语言内存模型之上叠加了虚函数表（vtable）、模板与 RAII 机制，使类型混淆与 UAF 尤为高发，常见于浏览器内核与虚拟化漏洞。"),
    cat!("lang-rust", "Rust", "lang", "默认内存安全，风险隐于 unsafe",
        "si:rust", 18,
        "由 Rust 编写的漏洞代码。所有权模型在安全子集内根除了绝大多数内存错误，残余风险主要集中在 `unsafe` 代码块、业务逻辑失误与上游依赖缺陷，在系统底层与密码学库中日益常见。"),
    cat!("lang-go", "Go", "lang", "云原生时代的高并发主力",
        "si:go", 190,
        "由 Go 语言编写的漏洞代码，广泛扎根于云基础设施、容器生态与网络服务。得益于内存安全特性，漏洞更偏向逻辑错误、路径穿越、HTTP 解析差异与 Goroutine 资源耗尽 DoS；它是 Docker、Kubernetes 及众多 CNCF 组件的实现语言。"),
    cat!("lang-python", "Python", "lang", "全能胶水、Web 与 AI 生态",
        "si:python", 50,
        "由 Python 编写的漏洞代码，横跨 Web 框架、自动化运维与机器学习栈。典型高发缺陷为不安全反序列化（pickle/YAML）、模板注入（SSTI）、经由 `os`/`subprocess` 触发的命令注入与路径穿越，也是当今 AI/ML 工具链的默认语言。"),
    cat!("lang-java", "Java", "lang", "企业级后端与 JVM 生态",
        "si:openjdk", 25,
        "由 Java 编写的漏洞代码，企业级系统与安卓后端的中流砥柱。漏洞焦点高度集中于不安全反序列化、表达式语言注入（OGNL/SpEL）与 JNDI 注入（如 Struts2 与 Log4Shell），庞大而繁杂的 JVM 生态堪称 Gadget 利用链的富矿。"),
    cat!("lang-kotlin", "Kotlin", "lang", "现代 JVM 与安卓开发首选",
        "si:kotlin", 300,
        "由 Kotlin 编写的漏洞代码，盛行于现代安卓应用与 JVM 服务端。虽显著降低了空指针隐患，却依然共享 JVM 生态的反序列化与注入攻击面；实战中常与 Java 复用同一套字节码逆向与审计工具。"),
    cat!("lang-javascript", "JavaScript", "lang", "浏览器前端与全栈通用语",
        "si:javascript", 54,
        "由 JavaScript 编写的漏洞代码，运行于全球浏览器与 Web 前端。高发缺陷包括 DOM 型 XSS、原型链污染与不安全动态代码求值，是客户端攻防与 Node.js 服务端漏洞的共同底层语言。"),
    cat!("lang-typescript", "TypeScript", "lang", "大型工程的强类型 JavaScript",
        "si:typescript", 210,
        "由 TypeScript 编写、编译为 JavaScript 运行于前端与 Node 服务的漏洞代码。静态类型检查虽能拦截部分低级失误，却挡不住运行时的注入、原型链污染与逻辑漏洞，常见于大型前端工程与 VS Code 扩展。"),
    cat!("lang-nodejs", "Node.js", "lang", "服务端 JavaScript 运行时",
        "si:nodedotjs", 130,
        "面向 Node.js 运行时及其 npm 庞大依赖生态的漏洞代码。标志性缺陷包括原型链污染、经由 `child_process` 引发的命令注入、路径穿越以及借依赖 Gadget 达成的 RCE，与浏览器端 JS 互为表里。"),
    cat!("lang-php", "PHP", "lang", "撑起 Web 长尾江山的常青树",
        "si:php", 232,
        "由 PHP 编写的漏洞代码，驱动着包括 WordPress 与大量存量系统在内的半壁 Web 江山。经典老三样——SQL 注入、文件包含（LFI/RFI）、对象注入反序列化——外加任意文件上传层出不穷，稳居 CMS 插件漏洞榜首。"),
    cat!("lang-ruby", "Ruby", "lang", "Rails 框架与优雅 DSL",
        "si:ruby", 356,
        "由 Ruby 编写的漏洞代码，最集中见于 Ruby on Rails 应用。典型漏洞涵盖批量赋值、YAML/Marshal 反序列化、SSTI 与反引号/`system` 命令注入，Rails “约定优于配置”的哲学在提升效率的同时也让此类缺陷极具规律性。"),
    cat!("lang-csharp", "C# / .NET", "lang", "微软企业级技术栈",
        "si:dotnet", 275,
        "运行于 .NET 平台的 C# 漏洞代码，广泛覆盖 ASP.NET Web 应用与 Windows 桌面软件。高危重灾区包括 `BinaryFormatter`/JSON 不安全反序列化、危险类型解析与 SQL 注入，ysoserial.net 是构造 .NET 反序列化利用链的利器。"),
    cat!("lang-swift", "Swift", "lang", "苹果生态现代主力语言",
        "si:swift", 28,
        "用于 iOS、macOS 及服务端开发的 Swift 漏洞代码。虽较 Objective-C 具备更强的内存安全性，但在跨语言互操作、业务逻辑以及 `UnsafePointer` 接口处仍存突破口，常置于 iOS 应用与系统语境下联合审计。"),
    cat!("lang-objective-c", "Objective-C", "lang", "苹果经典动态运行时",
        "si:apple", 218,
        "苹果平台历史悠久的 Objective-C 漏洞代码，至今仍广泛留存于大量应用与系统框架中。其 C 语言底层与动态消息派发机制并存，兼具内存破坏与逻辑绕过风险，是逆向存量 iOS/macOS 二进制时的常客。"),
    cat!("lang-perl", "Perl", "lang", "系统脚本与 CGI 遗珠",
        "si:perl", 72,
        "由 Perl 编写的漏洞代码，至今仍活跃在众多系统管理脚本与老旧 CGI 接口中。标志性漏洞为 `open`/反引号触发的命令注入、污点模式疏漏及类格式化字符串误用，常见于老牌网络设备的管理后台。"),
    cat!("lang-lua", "Lua", "lang", "轻量级嵌入式脚本引擎",
        "si:lua", 238,
        "深度嵌入游戏客户端、网络设备以及 Redis/nginx 扩展中的 Lua 漏洞代码。沙箱逃逸与不安全的 `load`/`loadstring` 动态执行反复上演，往往是攻破外层 C 语言宿主程序的理想切入层。"),
    cat!("lang-scala", "Scala", "lang", "JVM 上的函数式强兵",
        "si:scala", 6,
        "运行于 JVM 的 Scala 漏洞代码，常见于大数据平台与高并发后端。它在继承 JVM 反序列化与注入攻击面的同时，还引入了专属序列化库的特有隐患，通常可沿用 Java 生态工具展开审计。"),
    cat!("lang-elixir", "Elixir", "lang", "BEAM 虚拟机高并发利器",
        "si:elixir", 288,
        "运行在 BEAM/Erlang 虚拟机上的 Elixir 漏洞代码，常用于 Phoenix Web 框架与即时通信系统。漏洞多集中于原子表（Atom）耗尽引发的 DoS、不安全反序列化及模板/逻辑缺陷，与 Erlang 共享运行时特性。"),
    cat!("lang-erlang", "Erlang", "lang", "电信级容错 BEAM 生态",
        "si:erlang", 350,
        "扎根于电信网元、消息队列与 OTP/SSH 协议栈的 Erlang 漏洞代码。分布式节点协议暴露与二进制项（Term）反序列化风险尤为突出，近年爆发的 OTP SSH 未授权 RCE 更是敲响了警钟。"),
    cat!("lang-haskell", "Haskell", "lang", "纯函数式与严苛类型系统",
        "si:haskell", 268,
        "见于编译器、金融系统与安全工具链的 Haskell 漏洞代码。强类型系统拦截了大批常规缺陷，遗留隐患多为业务逻辑漏洞、空间泄漏导致的 DoS 以及上游依赖安全问题。"),
    cat!("lang-dart", "Dart", "lang", "Flutter 跨端应用主力",
        "si:dart", 182,
        "驱动 Flutter 移动与跨端应用的 Dart 漏洞代码。安全问题多聚集于本地敏感存储不当、原生平台通道（Platform Channel）越权调用，以及 Pub 依赖生态中的供应链风险。"),
    cat!("lang-r", "R 语言", "lang", "统计分析与数据科学",
        "si:r", 150,
        "统计建模与数据科学领域的 R 语言漏洞代码。主要隐患包括 RDS/RData 文件不安全反序列化、`system` 命令执行及 CRAN 包供应链风险，常见于处理外部不可信数据的数据分析流水线。"),
    cat!("lang-julia", "Julia", "lang", "高性能科学计算语言",
        "si:julia", 310,
        "面向科学计算与数值模拟的 Julia 漏洞代码。攻击面主要源于对象反序列化、对不可信表达式调用 `eval` 以及原生 C 互操作边界漏洞，是一支拥有独立包管理生态的新兴力量。"),
    cat!("lang-shell", "Shell 脚本", "lang", "Bash/sh 与系统胶水脚本",
        "si:gnubash", 64,
        "由 bash/sh 编写的系统运维与启动脚本漏洞代码。分词展开、未加引号的变量引用与 `eval` 让命令注入几乎无处不在——“破壳漏洞”（Shellshock）正是其惊人破坏力的历史注脚。"),
    cat!("lang-powershell", "PowerShell", "lang", "Windows 自动化运维核心",
        "lucide:square-terminal", 224,
        "Windows 自动化与系统管理核心语言 PowerShell 中的漏洞代码。风险高发于 `Invoke-Expression` 命令注入、不安全反序列化与过度信任的远程管理（WinRM），同时也是 Windows 红队后渗透的重头戏。"),
    cat!("lang-sql", "SQL / PLSQL", "lang", "存储过程与数据库内嵌逻辑",
        "lucide:database", 168,
        "采用各类 SQL 方言及过程化扩展（PL/SQL、T-SQL、PL/pgSQL）编写的数据库内部逻辑漏洞，涵盖存储过程中的动态 SQL 注入与定义者权限（Definer Rights）越权提权——有别于外层应用触发的常规 SQL 注入。"),
    cat!("lang-solidity", "Solidity", "lang", "以太坊虚拟机智能合约",
        "si:solidity", 240,
        "运行于以太坊虚拟机（EVM）的 Solidity 智能合约漏洞代码。标志性缺陷涵盖重入攻击、整数运算与访问控制失误以及未校验的外部调用，是链上黑客事件与 DeFi 巨额失窃的头号诱因。"),
    cat!("lang-assembly", "汇编语言 (Assembly)", "lang", "直面硬件的原始机器指令",
        "lucide:binary", 2,
        "见于引导程序、Shellcode、密码学热点路径中的手写汇编代码。分析完全回归寄存器、栈帧布局与调用约定的底层指令推演，也是一切 Pwn 载荷与深度逆向工程最终落脚的真实世界。"),
    cat!("lang-zig", "Zig", "lang", "现代系统级 C 语言继任者",
        "si:zig", 30,
        "定位于“更安全的 C”的新锐系统语言 Zig 编写的漏洞代码。尽管提供安全检查构建模式，手动内存管理仍残留缓冲区溢出与 UAF 隐患，在底层系统工具中崭露头角。"),
    cat!("lang-nim", "Nim", "lang", "兼具 Python 优雅的编译型语言",
        "si:nim", 58,
        "语法酷似 Python 的静态编译语言 Nim 编写的漏洞代码，常被用于系统工具乃至红队免杀载荷。风险多藏于不安全 FFI 互操作、裸指针操作与 `exec` 类系统调用之中。"),
    cat!("lang-groovy", "Groovy", "lang", "JVM 动态脚本与构建引擎",
        "si:apachegroovy", 100,
        "支撑 Jenkins 流水线与 Gradle 构建系统的 JVM 动态语言 Groovy 漏洞代码。强大的运行时元编程能力让沙箱逃逸与代码注入屡禁不止，堪称攻陷 CI/CD 构建集群的高频突破口。"),
    cat!("lang-clojure", "Clojure", "lang", "运行于 JVM 的现代 Lisp",
        "si:clojure", 108,
        "用于数据管道与 Web 后端的 JVM Lisp 方言 Clojure 漏洞代码。典型风险在于对不可信输入执行 `read`/`eval`，同时共享 JVM 生态的反序列化攻击面。"),
    cat!("lang-ocaml", "OCaml", "lang", "ML 家族工业级函数式语言",
        "si:ocaml", 38,
        "广泛应用于编译器、形式化验证与量化金融系统的 OCaml 漏洞代码。强静态类型大幅压缩了传统内存错误，残余风险主要落在 `Marshal` 反序列化、C FFI 绑定与业务逻辑缺陷，通过 opam 生态分发。"),
    cat!("lang-fsharp", "F#", "lang", ".NET 平台上的函数式语言",
        "si:fsharp", 196,
        ".NET 生态中的函数式语言 F# 漏洞代码。虽推崇不可变数据以减少状态错误，仍需防范 .NET 运行时的反序列化与跨语言互操作隐患。"),
    cat!("lang-vb", "Visual Basic", "lang", "VB.NET、VBA 宏与 VBScript",
        "lucide:square-code", 206,
        "Visual Basic 家族（VB.NET、Office VBA 宏与历史遗留 VBScript）漏洞代码。VBA 宏长期稳居钓鱼木马投递主力，VBScript 则是老旧 IE 与 Windows 组件的高危历史包袱，在传统政企系统中仍不鲜见。"),
    cat!("lang-fortran", "Fortran", "lang", "科学计算与超算常青树",
        "si:fortran", 140,
        "屹立于高性能计算（HPC）与科研基础设施的 Fortran 漏洞代码。定长数组与手工边界控制使其在海量数值运算中仍暗藏缓冲区溢出隐患。"),
    cat!("lang-cobol", "COBOL", "lang", "大型机核心业务血脉",
        "lucide:binary", 86,
        "至今仍承载全球核心银行与政务大型机的 COBOL 漏洞代码。隐患多源于定长 `PICTURE` 字段缓冲区处理失当，以及衔接现代 Web 前端的不安全桥接层；虽在公开 CVE 中罕见，一旦命中皆牵动要害。"),
    cat!("lang-delphi", "Delphi / Pascal", "lang", "Object Pascal 经典桌面软件",
        "si:delphi", 352,
        "广泛留存于长寿 Windows 桌面客户端与工控上位机的 Delphi / Object Pascal 漏洞代码。手动内存与字符串管理常埋下溢出与格式错误，是逆向传统桌面程序时的常客。"),
    cat!("lang-wasm", "WebAssembly", "lang", "跨平台可移植字节码",
        "si:webassembly", 100,
        "编译为 WebAssembly 并在浏览器或边缘运行时执行的漏洞代码。源语言的线性内存缺陷会原封不动带入 Wasm，叠加宿主函数绑定边界的新风险，正日益成为沙箱逃逸与逆向分析的新战场。"),
    cat!("lang-crystal", "Crystal", "lang", "类 Ruby 语法的原生编译语言",
        "si:crystal", 346,
        "拥有 Ruby 般流畅语法的编译型语言 Crystal 漏洞代码。虽具备静态类型保障，但底层 C 绑定与宏展开仍可能重新引入内存破坏与代码注入风险。"),
    cat!("lang-vyper", "Vyper", "lang", "Python 风格的 EVM 智能合约",
        "si:ethereum", 236,
        "面向以太坊虚拟机、风格近似 Python 的智能合约语言 Vyper。其设计刻意精简以求安全，但编译器自身缺陷（尤其是重入锁失效漏洞）曾引发链上巨额损失，是 Solidity 之外的第二大链上攻防语言。"),
    cat!("lang-apex", "Apex", "lang", "Salesforce 云平台专属代码",
        "lucide:cloud", 202,
        "Salesforce 平台类似 Java 的专属后端语言 Apex 漏洞代码。核心隐患包括 SOQL/SOSL 查询注入、数据共享规则（Sharing Rule）绕过以及不安全的外部接口回调，构成了独特的企业级 SaaS 攻击面。"),
];

// ===========================================================================
// Classification
// ===========================================================================

pub struct ClassifyInput<'a> {
    pub title: &'a str,
    pub description: &'a str,
    pub cwes: &'a [String],
    pub cpes: &'a [String],
    pub vendor: &'a str,
    pub product: &'a str,
    pub ecosystems: &'a [String],
    pub edb_platforms: &'a [String],
    pub msf_paths: &'a [String],
    pub kev: bool,
}

/// Return category slugs, deduplicated, strongest first; always >= 1.
pub fn classify(i: &ClassifyInput) -> Vec<&'static str> {
    let mut acc = Scorer::new();

    // --- CWE signals -------------------------------------------------------
    for raw in i.cwes {
        if let Some(n) = parse_cwe(raw) {
            for (slug, score) in cwe_signals(n) {
                acc.add(slug, *score);
            }
        }
    }

    // --- keyword signals (title + description) -----------------------------
    let mut hay = String::with_capacity(i.title.len() + i.description.len() + 2);
    hay.push_str(i.title);
    hay.push(' ');
    hay.push_str(i.description);
    let hay = hay.to_lowercase();
    for (needle, slug, score) in KEYWORDS {
        if word_contains(&hay, needle) {
            acc.add(slug, *score);
        }
    }

    // --- CPE signals -------------------------------------------------------
    let mut cpe_part_a = false;
    let mut cpe_part_oh = false;
    for cpe in i.cpes {
        let (part, vendor, product, target_sw) = parse_cpe(cpe);
        match part {
            "a" => cpe_part_a = true,
            "o" | "h" => cpe_part_oh = true,
            _ => {}
        }
        if !vendor.is_empty() || !product.is_empty() {
            for (slug, score) in product_signals(&vendor, &product) {
                acc.add(slug, score);
            }
        }
        // target_sw is a strong hosting-platform signal.
        for (slug, score) in target_sw_signals(&target_sw) {
            acc.add(slug, score);
        }
    }
    // Best-guess vendor/product from the caller.
    if !i.vendor.is_empty() || !i.product.is_empty() {
        let v = i.vendor.to_lowercase();
        let p = i.product.to_lowercase();
        for (slug, score) in product_signals(&v, &p) {
            acc.add(slug, score);
        }
    }
    let _ = (cpe_part_a, cpe_part_oh);

    // --- OSV ecosystem signals --------------------------------------------
    for eco in i.ecosystems {
        for (slug, score) in ecosystem_signals(&eco.to_lowercase()) {
            acc.add(slug, score);
        }
    }
    // Supply-chain only when the text actually indicates a malicious package.
    if word_contains(&hay, "typosquat")
        || word_contains(&hay, "malicious package")
        || word_contains(&hay, "dependency confusion")
        || word_contains(&hay, "supply chain")
        || word_contains(&hay, "supply-chain")
        || word_contains(&hay, "malicious code")
    {
        acc.add("supply-chain", 3);
    }

    // --- Exploit-DB platform signals --------------------------------------
    for plat in i.edb_platforms {
        for (slug, score) in edb_signals(&plat.to_lowercase()) {
            acc.add(slug, score);
        }
    }

    // --- Metasploit path signals ------------------------------------------
    for path in i.msf_paths {
        for (slug, score) in msf_signals(&path.to_lowercase()) {
            acc.add(slug, score);
        }
    }

    // --- outcome weighting -------------------------------------------------
    if i.kev {
        // Actively exploited: nudge the exploit-outcome and perimeter signals.
        if acc.has("vpn-edge") {
            acc.add("vpn-edge", 1);
        }
    }

    // --- finalize ----------------------------------------------------------
    let mut ranked = acc.ranked(); // score >= 2, sorted desc, stable

    // Guarantee at least one domain-group slug when anything matched.
    if !ranked.is_empty() && !ranked.iter().any(|s| is_domain(s)) {
        let inferred = infer_domain(&ranked);
        if !ranked.contains(&inferred) {
            ranked.push(inferred);
        }
    }

    if ranked.is_empty() {
        return vec!["misc"];
    }
    ranked.truncate(10);
    ranked
}

// --------------------------------------------------------------------------
// Scorer
// --------------------------------------------------------------------------

struct Scorer {
    items: Vec<(&'static str, i32)>,
}

impl Scorer {
    fn new() -> Self {
        Scorer { items: Vec::new() }
    }
    fn add(&mut self, slug: &'static str, score: i32) {
        for it in &mut self.items {
            if it.0 == slug {
                it.1 += score;
                return;
            }
        }
        self.items.push((slug, score));
    }
    fn has(&self, slug: &str) -> bool {
        self.items.iter().any(|it| it.0 == slug)
    }
    fn ranked(&self) -> Vec<&'static str> {
        let mut v: Vec<(&'static str, i32)> =
            self.items.iter().copied().filter(|it| it.1 >= 2).collect();
        // Stable sort by score descending; ties keep first-seen (priority) order.
        v.sort_by(|a, b| b.1.cmp(&a.1));
        v.into_iter().map(|it| it.0).collect()
    }
}

fn is_domain(slug: &str) -> bool {
    CATEGORIES
        .iter()
        .any(|c| c.slug == slug && c.group == "domain")
}

fn infer_domain(ranked: &[&'static str]) -> &'static str {
    const WEB_CLASSES: &[&str] = &[
        "sqli", "xss", "csrf", "ssrf", "xxe", "ssti", "path-traversal", "file-upload",
        "auth-bypass", "idor", "open-redirect", "request-smuggling", "command-injection",
        "code-injection", "deserialization", "injection-other", "prototype-pollution",
        "nosql-injection", "ldap-injection", "jwt-oauth", "cache-poisoning", "crlf-injection",
        "clickjacking-cors", "mass-assignment",
    ];
    const MEM_CLASSES: &[&str] = &[
        "buffer-overflow", "use-after-free", "double-free", "out-of-bounds",
        "format-string", "type-confusion", "integer-overflow", "null-deref",
    ];
    if ranked.iter().any(|s| WEB_CLASSES.contains(s)) {
        return "web";
    }
    if ranked.iter().any(|s| MEM_CLASSES.contains(s)) {
        return "pwn";
    }
    if ranked.iter().any(|s| *s == "weak-crypto" || *s == "cert-validation") {
        return "crypto";
    }
    "misc"
}

// --------------------------------------------------------------------------
// Text helpers
// --------------------------------------------------------------------------

/// Substring match with word boundaries for single words, plain substring for
/// phrases containing a space or hyphen. `needle` must already be lowercase;
/// `hay` must already be lowercase.
fn word_contains(hay: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let multi = needle.contains(' ');
    let nb = needle.as_bytes();
    let hb = hay.as_bytes();
    if nb.len() > hb.len() {
        return false;
    }
    let mut i = 0usize;
    while i + nb.len() <= hb.len() {
        if &hb[i..i + nb.len()] == nb {
            if multi {
                return true;
            }
            let before_ok = i == 0 || !is_word_byte(hb[i - 1]);
            let after_idx = i + nb.len();
            let after_ok = after_idx >= hb.len() || !is_word_byte(hb[after_idx]);
            if before_ok && after_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn parse_cwe(raw: &str) -> Option<u32> {
    // Accept "CWE-89", "cwe-89", "89". Ignore "NVD-CWE-*".
    let t = raw.trim();
    let digits: String = t.chars().rev().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    // Must be preceded by "CWE-" or be all digits, to avoid matching NVD-CWE-Other.
    let upper = t.to_uppercase();
    if upper.contains("CWE-OTHER") || upper.contains("NOINFO") || upper.contains("INSUFFICIENT") {
        return None;
    }
    let rev: String = digits.chars().rev().collect();
    rev.parse::<u32>().ok()
}

/// Parse a CPE 2.3 string into (part, vendor, product, target_sw), lowercased.
fn parse_cpe(cpe: &str) -> (&'static str, String, String, String) {
    // cpe:2.3:part:vendor:product:version:update:edition:lang:sw_edition:target_sw:target_hw:other
    let fields: Vec<&str> = cpe.split(':').collect();
    let part = match fields.get(2).map(|s| s.trim()) {
        Some("a") => "a",
        Some("o") => "o",
        Some("h") => "h",
        _ => "",
    };
    let get = |idx: usize| -> String {
        fields
            .get(idx)
            .map(|s| s.trim().to_lowercase())
            .filter(|s| s != "*" && s != "-" && !s.is_empty())
            .unwrap_or_default()
    };
    (part, get(3), get(4), get(10))
}

// --------------------------------------------------------------------------
// CWE -> signals
// --------------------------------------------------------------------------

type Sig = &'static [(&'static str, i32)];

fn cwe_signals(n: u32) -> Sig {
    match n {
        // --- Injection: SQL
        89 => &[("sqli", 3), ("web", 2)],
        564 => &[("sqli", 3), ("web", 2)],
        943 => &[("nosql-injection", 3), ("injection-other", 2), ("web", 1)],
        // --- Injection: XSS
        79 => &[("xss", 3), ("web", 2)],
        80 => &[("xss", 3), ("web", 2)],
        83 => &[("xss", 2), ("web", 2)],
        87 => &[("xss", 2), ("web", 1)],
        // --- CSRF / SSRF / XXE
        352 => &[("csrf", 3), ("web", 2)],
        918 => &[("ssrf", 3), ("web", 2)],
        611 => &[("xxe", 3), ("web", 2)],
        827 => &[("xxe", 2), ("web", 1)],
        776 => &[("xxe", 2), ("dos", 1)],
        // --- Template / code injection
        1336 => &[("ssti", 3), ("web", 2), ("code-injection", 1)],
        94 => &[("code-injection", 3), ("rce", 1)],
        95 => &[("code-injection", 3)],
        96 | 97 => &[("code-injection", 2)],
        917 => &[("code-injection", 3), ("web", 2)],
        // --- Deserialization
        502 => &[("deserialization", 3), ("rce", 1)],
        // --- Command injection
        77 => &[("command-injection", 3), ("web", 1)],
        78 => &[("command-injection", 3), ("rce", 1)],
        88 => &[("command-injection", 2)],
        624 => &[("code-injection", 2)],
        // --- Path traversal / inclusion
        22 | 23 => &[("path-traversal", 3), ("web", 1)],
        24 | 25 | 26 | 27 | 28 | 29 | 30 | 31 | 32 | 33 | 34 | 35 | 36 | 37 | 38 | 39 | 40 => {
            &[("path-traversal", 2)]
        }
        73 => &[("path-traversal", 2)],
        98 => &[("path-traversal", 2), ("web", 2), ("lang-php", 1)],
        // --- File upload
        434 => &[("file-upload", 3), ("web", 2)],
        // --- Authentication
        287 | 288 => &[("auth-bypass", 3)],
        289 => &[("auth-bypass", 2)],
        290 => &[("auth-bypass", 3)],
        291 => &[("auth-bypass", 2)],
        294 => &[("auth-bypass", 2)],
        303 | 304 | 305 => &[("auth-bypass", 2)],
        306 => &[("auth-bypass", 3)],
        307 => &[("auth-bypass", 1)],
        384 => &[("auth-bypass", 2)],
        521 => &[("auth-bypass", 1), ("weak-crypto", 1)],
        613 | 620 => &[("auth-bypass", 2)],
        640 => &[("auth-bypass", 2)],
        1390 => &[("auth-bypass", 3)],
        // --- Access control
        639 => &[("idor", 3)],
        284 => &[("idor", 2), ("auth-bypass", 1)],
        285 => &[("idor", 3)],
        862 | 863 => &[("idor", 3)],
        425 => &[("idor", 2), ("web", 1)],
        566 => &[("idor", 2)],
        // --- Open redirect
        601 => &[("open-redirect", 3), ("web", 2)],
        // --- Prototype pollution
        1321 => &[("prototype-pollution", 3), ("lang-javascript", 2)],
        // --- Request smuggling
        444 => &[("request-smuggling", 3), ("web", 2)],
        // --- Memory: overflow / OOB
        119 => &[("buffer-overflow", 3), ("pwn", 2)],
        120 => &[("buffer-overflow", 3), ("pwn", 2)],
        121 => &[("buffer-overflow", 3), ("pwn", 2)],
        122 => &[("buffer-overflow", 3), ("pwn", 2)],
        124 | 123 => &[("buffer-overflow", 2), ("pwn", 1)],
        787 => &[("out-of-bounds", 3), ("pwn", 2), ("buffer-overflow", 1)],
        788 => &[("out-of-bounds", 2), ("pwn", 1)],
        125 => &[("out-of-bounds", 3), ("pwn", 2)],
        126 | 127 => &[("out-of-bounds", 2), ("pwn", 1)],
        129 => &[("out-of-bounds", 1)],
        680 => &[("integer-overflow", 3), ("buffer-overflow", 1), ("pwn", 1)],
        // --- Integer
        190 => &[("integer-overflow", 3), ("pwn", 1)],
        191 => &[("integer-overflow", 3)],
        192 | 194 | 195 | 196 | 197 => &[("integer-overflow", 1)],
        369 => &[("dos", 2)],
        // --- Use-after-free / double-free
        416 => &[("use-after-free", 3), ("pwn", 2)],
        415 => &[("double-free", 3), ("pwn", 2)],
        824 => &[("use-after-free", 1), ("pwn", 1)],
        825 => &[("use-after-free", 1)],
        // --- Format string
        134 => &[("format-string", 3), ("pwn", 2)],
        // --- Type confusion
        843 => &[("type-confusion", 3), ("pwn", 2)],
        704 => &[("type-confusion", 1)],
        // --- NULL deref
        476 => &[("null-deref", 3), ("dos", 1)],
        // --- Race conditions
        362 => &[("race-condition", 3)],
        363 | 364 | 365 | 366 => &[("race-condition", 2)],
        367 => &[("race-condition", 3), ("symlink", 2)],
        // --- DoS / resource
        400 => &[("dos", 3)],
        770 => &[("dos", 2)],
        771 => &[("dos", 1)],
        772 => &[("memory-leak", 3), ("dos", 1)],
        401 => &[("memory-leak", 3), ("dos", 1)],
        404 => &[("memory-leak", 2)],
        459 => &[("memory-leak", 1)],
        674 => &[("dos", 2)],
        835 => &[("dos", 2)],
        1333 => &[("redos", 3), ("dos", 2)],
        409 => &[("dos", 1)],
        // --- Info disclosure
        200 => &[("info-disclosure", 3)],
        209 => &[("info-disclosure", 3)],
        532 => &[("info-disclosure", 3), ("forensics", 2)],
        538 => &[("info-disclosure", 2), ("osint", 2)],
        204 => &[("osint", 3), ("info-disclosure", 2)],
        548 | 527 | 530 | 540 | 615 | 1230 => &[("osint", 3), ("info-disclosure", 2)],
        359 => &[("info-disclosure", 2), ("osint", 2)],
        497 => &[("info-disclosure", 2)],
        212 | 213 => &[("info-disclosure", 2)],
        312 => &[("info-disclosure", 2), ("forensics", 2)],
        313 => &[("info-disclosure", 2), ("forensics", 2)],
        314 | 315 | 316 | 317 | 318 => &[("info-disclosure", 1), ("forensics", 1)],
        522 => &[("info-disclosure", 2), ("hardcoded-creds", 1)],
        526 => &[("info-disclosure", 1)],
        598 => &[("info-disclosure", 2), ("web", 1)],
        // --- Hardcoded / default creds
        798 => &[("hardcoded-creds", 3), ("reverse", 2)],
        259 => &[("hardcoded-creds", 3)],
        256 | 257 | 258 | 260 => &[("hardcoded-creds", 2)],
        321 => &[("hardcoded-creds", 3), ("crypto", 2), ("reverse", 1)],
        1392 => &[("hardcoded-creds", 3)],
        1393 => &[("weak-crypto", 2), ("hardcoded-creds", 1)],
        // --- Weak crypto
        326 => &[("weak-crypto", 3), ("crypto", 2)],
        327 => &[("weak-crypto", 3), ("crypto", 2)],
        328 => &[("weak-crypto", 3), ("crypto", 2)],
        916 => &[("weak-crypto", 3), ("crypto", 2)],
        759 | 760 => &[("weak-crypto", 2), ("crypto", 1)],
        330 => &[("insecure-randomness", 3), ("weak-crypto", 2), ("crypto", 1)],
        331 => &[("insecure-randomness", 3), ("weak-crypto", 2), ("crypto", 1)],
        335 | 336 | 337 | 338 | 339 | 340 => &[("insecure-randomness", 3), ("weak-crypto", 1), ("crypto", 1)],
        323 => &[("weak-crypto", 2), ("crypto", 1)],
        347 => &[("weak-crypto", 3), ("crypto", 2), ("cert-validation", 1)],
        1240 => &[("weak-crypto", 2), ("crypto", 1)],
        780 => &[("weak-crypto", 1), ("crypto", 1)],
        // --- Certificate validation
        295 => &[("cert-validation", 3), ("crypto", 2)],
        296 | 297 | 298 => &[("cert-validation", 2), ("crypto", 1)],
        299 => &[("cert-validation", 2), ("crypto", 1)],
        599 => &[("cert-validation", 3), ("crypto", 2)],
        // --- Privilege escalation
        266 | 267 | 268 | 269 => &[("privesc", 3)],
        250 => &[("privesc", 3)],
        271 | 272 | 273 | 274 => &[("privesc", 2)],
        276 => &[("privesc", 2)],
        732 => &[("privesc", 2), ("info-disclosure", 1)],
        427 => &[("dll-hijacking", 3), ("privesc", 2), ("windows-privesc", 1)],
        428 | 426 | 114 => &[("dll-hijacking", 3), ("privesc", 2), ("windows-privesc", 1)],
        // --- LLM / AI
        1426 => &[("ai-ml", 3)],
        1427 => &[("ai-ml", 3)],
        // --- Other injection
        90 => &[("ldap-injection", 3), ("injection-other", 2), ("web", 1)],
        643 | 652 => &[("ldap-injection", 3), ("web", 1)],
        91 => &[("injection-other", 2), ("xxe", 1)],
        93 => &[("crlf-injection", 3), ("web", 1)],
        113 => &[("crlf-injection", 3), ("web", 1)],
        644 => &[("crlf-injection", 2), ("web", 1)],
        915 => &[("mass-assignment", 3), ("api-security", 2), ("web", 1)],
        840 | 841 => &[("mass-assignment", 3), ("web", 1)],
        1021 => &[("clickjacking-cors", 3), ("web", 2)],
        942 | 346 => &[("clickjacking-cors", 3), ("web", 2)],
        524 | 525 | 349 => &[("cache-poisoning", 2), ("web", 1)],
        59 | 61 | 62 | 64 => &[("symlink", 3), ("privesc", 2)],
        1236 => &[("injection-other", 2), ("web", 1)],
        208 | 385 | 1300 | 1303 | 1264 => &[("side-channel", 3), ("info-disclosure", 1)],
        203 => &[("osint", 2), ("side-channel", 2), ("info-disclosure", 1)],
        506 | 507 | 508 | 510 | 511 | 512 | 912 => &[("malware", 3), ("supply-chain", 1)],
        1191 | 1242 | 1244 | 1263 => &[("firmware", 2), ("hardware-iot", 2)],
        117 => &[("injection-other", 2), ("forensics", 1)],
        _ => &[],
    }
}

// --------------------------------------------------------------------------
// Keywords -> signals
// --------------------------------------------------------------------------

static KEYWORDS: &[(&str, &'static str, i32)] = &[
    // --- languages with few ecosystem signals
    ("typescript", "lang-typescript", 3), (".ts file", "lang-typescript", 2), ("deno", "lang-typescript", 2), ("angular", "lang-typescript", 2), ("nestjs", "lang-typescript", 3),
    ("kotlin", "lang-kotlin", 3), ("ktor", "lang-kotlin", 3), ("jetbrains", "lang-kotlin", 1),
    ("lua", "lang-lua", 3), ("luajit", "lang-lua", 3), ("openresty", "lang-lua", 2), ("lua script", "lang-lua", 3), ("eval script", "lang-lua", 1),
    ("powershell", "lang-powershell", 3), ("ps1", "lang-powershell", 2), ("cmdlet", "lang-powershell", 3),
    ("bash", "lang-shell", 2), ("shell script", "lang-shell", 3), ("shellshock", "lang-shell", 3), ("/bin/sh", "lang-shell", 2), ("busybox", "lang-shell", 2), ("zsh", "lang-shell", 3), ("environment variable", "lang-shell", 1),
    ("solidity", "lang-solidity", 3), ("smart contract", "lang-solidity", 2), ("erc-20", "lang-solidity", 3), ("erc20", "lang-solidity", 3), ("evm", "lang-solidity", 2), ("reentrancy", "lang-solidity", 3),
    ("vyper", "lang-vyper", 3),
    ("scala", "lang-scala", 3), ("akka", "lang-scala", 3), ("play framework", "lang-scala", 3), ("apache spark", "lang-scala", 2), ("finagle", "lang-scala", 3),
    ("webassembly", "lang-wasm", 3), ("wasm", "lang-wasm", 3), ("wasmtime", "lang-wasm", 3), ("wasmer", "lang-wasm", 3), ("wasm3", "lang-wasm", 3),
    ("zig", "lang-zig", 3), ("nim", "lang-nim", 2), ("nimble package", "lang-nim", 3), ("crystal", "lang-crystal", 2), ("kemal", "lang-crystal", 3),
    ("cobol", "lang-cobol", 3), ("mainframe", "lang-cobol", 2), ("z/os", "lang-cobol", 2), ("cics", "lang-cobol", 2),
    ("fortran", "lang-fortran", 3), ("gfortran", "lang-fortran", 3), ("delphi", "lang-delphi", 3), ("embarcadero", "lang-delphi", 3), ("rad studio", "lang-delphi", 3), ("free pascal", "lang-delphi", 3), ("pascal", "lang-delphi", 2),
    ("f#", "lang-fsharp", 3), ("fsharp", "lang-fsharp", 3), ("apex", "lang-apex", 1), ("salesforce", "lang-apex", 2), ("visualforce", "lang-apex", 3),
    ("assembly", "lang-assembly", 1), ("shellcode", "lang-assembly", 3), ("inline assembly", "lang-assembly", 3), ("x86 instruction", "lang-assembly", 3), ("arm64 instruction", "lang-assembly", 3), ("microcode", "lang-assembly", 3),
    ("clojure", "lang-clojure", 3), ("leiningen", "lang-clojure", 3),
    // --- osint (exposure an outsider can harvest)
    ("user enumeration", "osint", 3), ("username enumeration", "osint", 3), ("account enumeration", "osint", 3), ("email enumeration", "osint", 3), ("enumerate users", "osint", 3), ("enumerate valid", "osint", 3),
    ("directory listing", "osint", 3), ("directory indexing", "osint", 2), (".git directory", "osint", 3), ("exposed .git", "osint", 3), (".env file", "osint", 3), (".ds_store", "osint", 3),
    ("exif", "osint", 3), ("metadata", "osint", 1), ("geolocation", "osint", 2), ("gps coordinates", "osint", 3), ("publicly accessible", "osint", 2), ("unauthenticated access to", "osint", 1),
    ("search engine", "osint", 2), ("indexed by", "osint", 2), ("robots.txt", "osint", 2), ("sitemap", "osint", 1), ("backup file", "osint", 2), ("swagger ui", "osint", 1),
    ("leaks the email", "osint", 3), ("email addresses", "osint", 2), ("phone number", "osint", 2), ("personal information", "osint", 2), ("pii", "osint", 2), ("social media", "osint", 2),
    ("api key exposed", "osint", 3), ("exposes api key", "osint", 3), ("source map", "osint", 2), ("version disclosure", "osint", 2), ("banner", "osint", 1), ("internal ip address", "osint", 3),
    // --- cloud
    ("aws", "cloud", 2), ("amazon web services", "cloud", 3), ("azure", "cloud", 2), ("microsoft entra", "cloud", 2), ("google cloud", "cloud", 3), ("gcp", "cloud", 2),
    ("oracle cloud", "cloud", 3), ("alibaba cloud", "cloud", 3), ("ibm cloud", "cloud", 3), ("cloud foundry", "cloud", 3), ("openstack", "cloud", 3), ("cloudstack", "cloud", 3),
    ("s3 bucket", "cloud", 3), ("amazon s3", "cloud", 3), ("iam role", "cloud", 3), ("iam policy", "cloud", 3), ("instance metadata", "cloud", 3), ("imds", "cloud", 3), ("169.254.169.254", "cloud", 3),
    ("lambda function", "cloud", 3), ("serverless", "cloud", 2), ("cloud function", "cloud", 3), ("tenant isolation", "cloud", 3), ("cross-tenant", "cloud", 3), ("multi-tenant", "cloud", 2),
    ("sts token", "cloud", 2), ("service principal", "cloud", 2), ("managed identity", "cloud", 3), ("key vault", "cloud", 2), ("cloud storage", "cloud", 2), ("saas", "cloud", 1),
    ("aws sdk", "cloud", 2), ("boto3", "cloud", 3), ("azure sdk", "cloud", 2), ("cloudformation", "cloud", 3), ("pulumi", "cloud", 2), ("minio", "cloud", 2), ("ceph", "cloud", 2),
    // --- added CTF domains / classes
    ("nosql injection", "nosql-injection", 3), ("mongodb injection", "nosql-injection", 3), ("$where", "nosql-injection", 1), ("$ne", "nosql-injection", 1),
    ("ldap injection", "ldap-injection", 3), ("xpath injection", "ldap-injection", 3), ("ldap filter", "ldap-injection", 1),
    ("jwt", "jwt-oauth", 2), ("json web token", "jwt-oauth", 2), ("oauth", "jwt-oauth", 2), ("openid connect", "jwt-oauth", 2), ("saml", "jwt-oauth", 2),
    ("redirect_uri", "jwt-oauth", 2), ("alg none", "jwt-oauth", 2), ("algorithm confusion", "jwt-oauth", 2), ("single sign-on", "jwt-oauth", 1),
    ("cache poisoning", "cache-poisoning", 3), ("cache deception", "cache-poisoning", 3), ("unkeyed header", "cache-poisoning", 2),
    ("crlf injection", "crlf-injection", 3), ("http response splitting", "crlf-injection", 3), ("header injection", "crlf-injection", 2),
    ("cors", "clickjacking-cors", 2), ("cross-origin resource sharing", "clickjacking-cors", 3), ("clickjacking", "clickjacking-cors", 3), ("x-frame-options", "clickjacking-cors", 2),
    ("regular expression denial of service", "redos", 3), ("redos", "redos", 3), ("catastrophic backtracking", "redos", 3), ("inefficient regular expression", "redos", 3),
    ("mass assignment", "mass-assignment", 3), ("business logic", "mass-assignment", 2), ("negative quantity", "mass-assignment", 2),
    ("dll hijacking", "dll-hijacking", 3), ("dll search order", "dll-hijacking", 3), ("dll preloading", "dll-hijacking", 3), ("unquoted service path", "dll-hijacking", 3),
    ("uncontrolled search path", "dll-hijacking", 3), ("binary planting", "dll-hijacking", 3), ("dylib hijack", "dll-hijacking", 3), ("ld_preload", "dll-hijacking", 1),
    ("symlink", "symlink", 2), ("symbolic link", "symlink", 2), ("hard link", "symlink", 2), ("junction", "symlink", 1), ("link following", "symlink", 3), ("toctou", "symlink", 2),
    ("predictable", "insecure-randomness", 1), ("insufficient entropy", "insecure-randomness", 3), ("weak random", "insecure-randomness", 3), ("prng", "insecure-randomness", 2), ("math.random", "insecure-randomness", 3),
    ("malware", "malware", 2), ("malicious code", "malware", 3), ("backdoor", "malware", 2), ("trojan", "malware", 2), ("ransomware", "malware", 2), ("embedded malicious", "malware", 3), ("typosquat", "malware", 2),
    ("firmware", "firmware", 2), ("bootloader", "firmware", 2), ("u-boot", "firmware", 3), ("uefi", "firmware", 3), ("bios", "firmware", 2), ("baseboard management", "firmware", 3), ("bmc", "firmware", 2), ("secure boot", "firmware", 2), ("rtos", "firmware", 2), ("jtag", "firmware", 2), ("uart", "firmware", 1),
    ("vehicle", "automotive", 2), ("automotive", "automotive", 3), ("infotainment", "automotive", 3), ("can bus", "automotive", 3), ("telematics", "automotive", 3), ("ecu", "automotive", 2), ("head unit", "automotive", 3), ("tesla", "automotive", 2), ("key fob", "automotive", 3), ("ev charger", "automotive", 3), ("charging station", "automotive", 2), ("ocpp", "automotive", 3),
    ("anti-cheat", "game-hacking", 3), ("anticheat", "game-hacking", 3), ("game server", "game-hacking", 3), ("game client", "game-hacking", 3), ("unreal engine", "game-hacking", 3), ("unity engine", "game-hacking", 3), ("minecraft", "game-hacking", 3), ("steam", "game-hacking", 2), ("source engine", "game-hacking", 3), ("save file", "game-hacking", 1),
    ("macos", "macos", 2), ("mac os x", "macos", 2), ("tcc", "macos", 2), ("gatekeeper", "macos", 3), ("xnu", "macos", 3), ("xpc", "macos", 2), ("launchd", "macos", 2), ("notarization", "macos", 3),
    ("graphql", "api-security", 3), ("rest api", "api-security", 2), ("api endpoint", "api-security", 2), ("grpc", "api-security", 2), ("openapi", "api-security", 2), ("swagger", "api-security", 2), ("api key", "api-security", 1), ("rate limit", "api-security", 1),
    ("bluetooth", "radio-sdr", 2), ("bluetooth low energy", "radio-sdr", 3), ("ble", "radio-sdr", 1), ("zigbee", "radio-sdr", 3), ("z-wave", "radio-sdr", 3), ("lora", "radio-sdr", 3), ("rfid", "radio-sdr", 3), ("nfc", "radio-sdr", 2), ("sub-ghz", "radio-sdr", 3), ("rolling code", "radio-sdr", 3), ("gps spoofing", "radio-sdr", 3), ("software defined radio", "radio-sdr", 3), ("mifare", "radio-sdr", 3),
    ("side-channel", "side-channel", 3), ("side channel", "side-channel", 3), ("timing attack", "side-channel", 3), ("observable timing", "side-channel", 3), ("speculative execution", "side-channel", 3), ("transient execution", "side-channel", 3), ("spectre", "side-channel", 3), ("meltdown", "side-channel", 3), ("rowhammer", "side-channel", 3), ("fault injection", "side-channel", 2), ("power analysis", "side-channel", 3), ("cache timing", "side-channel", 3),
    ("satellite", "space", 3), ("ground station", "space", 3), ("cubesat", "space", 3), ("spacecraft", "space", 3), ("ccsds", "space", 3), ("flight software", "space", 3), ("core flight system", "space", 3), ("f prime", "space", 2), ("telecommand", "space", 3),
    // telecom
    ("5g core", "telecom", 2), ("lte", "telecom", 1), ("baseband", "telecom", 2), ("ss7", "telecom", 2),
    ("diameter protocol", "telecom", 2), ("gtp-u", "telecom", 2), ("gtp-c", "telecom", 2), ("ims ", "telecom", 1),
    ("voip", "telecom", 2), ("sip message", "telecom", 2), ("sip request", "telecom", 2), ("session initiation protocol", "telecom", 2),
    ("eNodeB", "telecom", 2), ("enodeb", "telecom", 2), ("gnodeb", "telecom", 2), ("modem firmware", "telecom", 2), ("sim card", "telecom", 2),
    ("esim", "telecom", 2), ("sms", "telecom", 1), ("asterisk", "telecom", 2), ("pbx", "telecom", 2),
    // devsecops
    ("ci/cd", "devsecops", 2), ("pipeline", "devsecops", 1), ("github actions", "devsecops", 2), ("workflow file", "devsecops", 2),
    ("gitlab ci", "devsecops", 2), ("runner", "devsecops", 1), ("terraform", "devsecops", 2), ("helm chart", "devsecops", 2),
    ("infrastructure as code", "devsecops", 2), ("secrets manager", "devsecops", 2), ("artifact", "devsecops", 1), ("build system", "devsecops", 2),
    // outcome / class
    ("sql injection", "sqli", 2),
    ("blind sql", "sqli", 2),
    ("cross-site scripting", "xss", 2),
    ("cross site scripting", "xss", 2),
    ("stored xss", "xss", 2),
    ("reflected xss", "xss", 2),
    ("cross-site request forgery", "csrf", 2),
    ("server-side request forgery", "ssrf", 2),
    ("server side request forgery", "ssrf", 2),
    ("xml external entity", "xxe", 2),
    ("external entity", "xxe", 1),
    ("server-side template", "ssti", 2),
    ("template injection", "ssti", 2),
    ("deserializ", "deserialization", 2),
    ("unserializ", "deserialization", 2),
    ("unsafe reflection", "code-injection", 1),
    ("command injection", "command-injection", 2),
    ("os command", "command-injection", 2),
    ("shell command", "command-injection", 1),
    ("code injection", "code-injection", 2),
    ("arbitrary code", "rce", 2),
    ("remote code execution", "rce", 2),
    ("execute arbitrary", "rce", 2),
    ("arbitrary command", "command-injection", 2),
    ("eval injection", "code-injection", 2),
    ("ognl", "code-injection", 2),
    ("expression language", "code-injection", 1),
    ("jndi", "code-injection", 2),
    ("path traversal", "path-traversal", 2),
    ("directory traversal", "path-traversal", 2),
    ("local file inclusion", "path-traversal", 2),
    ("remote file inclusion", "path-traversal", 2),
    ("arbitrary file read", "path-traversal", 1),
    ("arbitrary file upload", "file-upload", 2),
    ("unrestricted upload", "file-upload", 2),
    ("file upload", "file-upload", 1),
    ("authentication bypass", "auth-bypass", 2),
    ("auth bypass", "auth-bypass", 2),
    ("improper authentication", "auth-bypass", 2),
    ("bypass authentication", "auth-bypass", 2),
    ("missing authentication", "auth-bypass", 2),
    ("insecure direct object", "idor", 2),
    ("broken access control", "idor", 2),
    ("improper authorization", "idor", 2),
    ("improper access control", "idor", 2),
    ("open redirect", "open-redirect", 2),
    ("prototype pollution", "prototype-pollution", 2),
    ("request smuggling", "request-smuggling", 2),
    ("response splitting", "injection-other", 2),
    ("crlf injection", "injection-other", 2),
    ("ldap injection", "injection-other", 2),
    ("xpath injection", "injection-other", 2),
    ("header injection", "injection-other", 1),
    // memory classes
    ("buffer overflow", "buffer-overflow", 2),
    ("stack-based buffer overflow", "buffer-overflow", 2),
    ("stack buffer overflow", "buffer-overflow", 2),
    ("heap-based buffer overflow", "buffer-overflow", 2),
    ("heap overflow", "buffer-overflow", 2),
    ("heap corruption", "buffer-overflow", 1),
    ("use-after-free", "use-after-free", 2),
    ("use after free", "use-after-free", 2),
    ("double free", "double-free", 2),
    ("integer overflow", "integer-overflow", 2),
    ("format string", "format-string", 2),
    ("type confusion", "type-confusion", 2),
    ("out-of-bounds", "out-of-bounds", 2),
    ("out of bounds", "out-of-bounds", 2),
    ("oob read", "out-of-bounds", 1),
    ("oob write", "out-of-bounds", 1),
    ("race condition", "race-condition", 2),
    ("toctou", "race-condition", 2),
    ("time-of-check", "race-condition", 1),
    ("null pointer", "null-deref", 2),
    ("memory leak", "memory-leak", 2),
    ("denial of service", "dos", 2),
    ("denial-of-service", "dos", 2),
    ("infinite loop", "dos", 1),
    ("information disclosure", "info-disclosure", 2),
    ("information exposure", "info-disclosure", 2),
    ("sensitive information", "info-disclosure", 1),
    ("hardcoded", "hardcoded-creds", 2),
    ("hard-coded", "hardcoded-creds", 2),
    ("default credentials", "hardcoded-creds", 2),
    ("default password", "hardcoded-creds", 2),
    ("weak encryption", "weak-crypto", 2),
    ("weak cipher", "weak-crypto", 2),
    ("insufficient entropy", "weak-crypto", 2),
    ("predictable", "weak-crypto", 1),
    ("certificate validation", "cert-validation", 2),
    ("certificate verification", "cert-validation", 2),
    ("privilege escalation", "privesc", 2),
    ("elevation of privilege", "privesc", 2),
    ("gain root", "privesc", 2),
    ("gain privileges", "privesc", 1),
    ("sandbox escape", "sandbox-escape", 2),
    ("sandbox bypass", "sandbox-escape", 2),
    // domains
    ("kernel", "kernel", 2),
    ("privilege escalation", "privesc", 1),
    ("prompt injection", "ai-ml", 3),
    ("large language model", "ai-ml", 2),
    ("llm", "ai-ml", 2),
    ("machine learning", "ai-ml", 1),
    ("smart contract", "blockchain", 3),
    ("reentrancy", "blockchain", 2),
    ("kubernetes", "containers", 2),
    ("container escape", "containers", 3),
    ("docker", "containers", 2),
    ("bluetooth", "wireless", 2),
    ("wi-fi", "wireless", 2),
    ("wifi", "wireless", 2),
    ("wpa2", "wireless", 2),
    ("plc", "ics-scada", 2),
    ("scada", "ics-scada", 2),
    ("modbus", "ics-scada", 2),
    ("android", "mobile-android", 2),
    ("ios", "mobile-ios", 2),
    ("iphone", "mobile-ios", 2),
    ("ipados", "mobile-ios", 2),
    ("router", "hardware-iot", 2),
    ("firmware", "hardware-iot", 2),
    ("ip camera", "hardware-iot", 2),
    ("wordpress plugin", "cms", 2),
    ("wordpress", "cms", 2),
    ("drupal", "cms", 2),
    ("joomla", "cms", 2),
    ("active directory", "active-directory", 3),
    ("domain controller", "active-directory", 3),
    ("kerberos", "active-directory", 2),
    ("ntlm", "active-directory", 2),
    ("exchange server", "email", 2),
    ("jit", "browser", 1),
    ("v8", "browser", 2),
    ("webkit", "browser", 2),
    ("chromium", "browser", 2),
    ("spidermonkey", "browser", 2),
    ("javascriptcore", "browser", 2),
    ("hypervisor", "virtualization", 2),
    ("guest-to-host", "virtualization", 2),
    ("steganography", "stego", 2),
    // language hints
    ("in the linux kernel", "lang-c", 1),
];

// --------------------------------------------------------------------------
// CPE vendor/product -> signals
// --------------------------------------------------------------------------

/// (vendor_substr, product_substr, signals). Empty vendor matches any vendor.
/// Longer / more specific rules may add alongside general ones; all matches apply.
static PRODUCTS: &[(&str, &str, Sig)] = &[
    // --- language products
    ("microsoft", "typescript", &[("lang-typescript", 3)]), ("", "deno", &[("lang-typescript", 3), ("lang-rust", 1)]), ("angular", "", &[("lang-typescript", 3)]), ("", "nestjs", &[("lang-typescript", 3)]),
    ("jetbrains", "kotlin", &[("lang-kotlin", 3)]), ("jetbrains", "ktor", &[("lang-kotlin", 3)]), ("jetbrains", "", &[("lang-kotlin", 1)]),
    ("lua", "lua", &[("lang-lua", 3), ("lang-c", 1)]), ("", "luajit", &[("lang-lua", 3)]), ("openresty", "", &[("lang-lua", 2)]), ("", "lua-nginx-module", &[("lang-lua", 3)]),
    ("microsoft", "powershell", &[("lang-powershell", 3)]), ("", "powershell_core", &[("lang-powershell", 3)]),
    ("gnu", "bash", &[("lang-shell", 3)]), ("", "zsh", &[("lang-shell", 3)]), ("busybox", "busybox", &[("lang-shell", 2), ("hardware-iot", 1)]),
    ("ethereum", "solidity", &[("lang-solidity", 3), ("blockchain", 2)]), ("soliditylang", "solidity", &[("lang-solidity", 3)]), ("vyperlang", "vyper", &[("lang-vyper", 3), ("blockchain", 2)]),
    ("lightbend", "", &[("lang-scala", 3)]), ("", "akka", &[("lang-scala", 3)]), ("", "play_framework", &[("lang-scala", 3)]), ("scala-lang", "", &[("lang-scala", 3)]),
    ("bytecodealliance", "wasmtime", &[("lang-wasm", 3), ("lang-rust", 2)]), ("wasmerio", "", &[("lang-wasm", 3)]), ("", "wasm3", &[("lang-wasm", 3)]), ("", "binaryen", &[("lang-wasm", 3)]), ("", "wabt", &[("lang-wasm", 3)]),
    ("ziglang", "zig", &[("lang-zig", 3)]), ("nim-lang", "", &[("lang-nim", 3)]), ("crystal-lang", "", &[("lang-crystal", 3)]),
    ("embarcadero", "", &[("lang-delphi", 3)]), ("freepascal", "", &[("lang-delphi", 3)]), ("salesforce", "", &[("lang-apex", 2), ("cloud", 1)]),
    ("microfocus", "cobol", &[("lang-cobol", 3)]), ("", "gnucobol", &[("lang-cobol", 3)]), ("", "gfortran", &[("lang-fortran", 3)]), ("", "nasm", &[("lang-assembly", 3)]), ("", "yasm", &[("lang-assembly", 3)]),
    // --- cloud
    ("openstack", "", &[("cloud", 3)]), ("apache", "cloudstack", &[("cloud", 3)]), ("minio", "", &[("cloud", 3)]), ("", "minio", &[("cloud", 3)]),
    ("ceph", "", &[("cloud", 2)]), ("", "ceph", &[("cloud", 2)]), ("cloudfoundry", "", &[("cloud", 3)]), ("pivotal_software", "cloud_foundry", &[("cloud", 3)]),
    ("google", "cloud_sdk", &[("cloud", 3)]), ("", "google_cloud_platform", &[("cloud", 3)]), ("oracle", "cloud_infrastructure", &[("cloud", 3)]),
    ("", "aws_sdk", &[("cloud", 3)]), ("", "boto3", &[("cloud", 3)]), ("", "localstack", &[("cloud", 3)]), ("", "nextcloud_server", &[("cloud", 2)]), ("nextcloud", "", &[("cloud", 2)]),
    ("owncloud", "", &[("cloud", 2)]), ("", "seafile", &[("cloud", 2)]), ("", "openshift", &[("cloud", 3), ("containers", 2)]), ("", "rancher", &[("cloud", 2), ("containers", 2)]),
    ("", "cloud-init", &[("cloud", 3)]), ("canonical", "cloud-init", &[("cloud", 3)]), ("", "eucalyptus", &[("cloud", 3)]), ("", "proxmox_virtual_environment", &[("cloud", 1), ("virtualization", 2)]),
    // --- added domains
    ("tesla", "", &[("automotive", 3)]),
    ("", "openbmc", &[("firmware", 3)]), ("", "u-boot", &[("firmware", 3), ("lang-c", 2)]), ("denx", "", &[("firmware", 3)]),
    ("insyde", "", &[("firmware", 3)]), ("phoenix", "securecore", &[("firmware", 3)]), ("ami", "", &[("firmware", 3)]), ("", "edk2", &[("firmware", 3)]), ("tianocore", "", &[("firmware", 3)]),
    ("", "supermicro_bmc", &[("firmware", 3)]), ("", "integrated_dell_remote_access_controller", &[("firmware", 3)]), ("", "integrated_lights-out", &[("firmware", 3)]),
    ("", "zephyr", &[("firmware", 3), ("lang-c", 2)]), ("zephyrproject", "", &[("firmware", 3)]), ("", "freertos", &[("firmware", 3), ("lang-c", 2)]), ("", "threadx", &[("firmware", 3)]), ("", "contiki-ng", &[("firmware", 3), ("radio-sdr", 1)]),
    ("", "bluez", &[("radio-sdr", 3), ("lang-c", 2)]), ("", "nimble", &[("radio-sdr", 3)]), ("", "bluedroid", &[("radio-sdr", 3)]), ("", "esp-idf", &[("firmware", 2), ("radio-sdr", 2)]), ("espressif", "", &[("firmware", 2), ("radio-sdr", 2)]),
    ("", "minecraft", &[("game-hacking", 3)]), ("", "steam", &[("game-hacking", 3)]), ("valvesoftware", "", &[("game-hacking", 3)]), ("valve", "", &[("game-hacking", 3)]), ("epicgames", "", &[("game-hacking", 3)]), ("", "unreal_engine", &[("game-hacking", 3)]), ("", "godot", &[("game-hacking", 3)]), ("", "garrysmod", &[("game-hacking", 3)]),
    ("apple", "macos", &[("macos", 3)]), ("apple", "mac_os_x", &[("macos", 3)]), ("apple", "macos_server", &[("macos", 3)]),
    ("", "graphql", &[("api-security", 3)]), ("", "graphql-java", &[("api-security", 3)]), ("", "apollo_server", &[("api-security", 3)]), ("", "hasura", &[("api-security", 3)]), ("", "kong", &[("api-security", 2)]), ("", "tyk", &[("api-security", 2)]),
    ("nasa", "", &[("space", 3)]), ("", "cfs", &[("space", 2)]), ("", "fprime", &[("space", 3)]), ("", "yamcs", &[("space", 3)]), ("", "openc3", &[("space", 3)]), ("", "cosmos", &[("space", 1)]),
    // --- telecom
    ("digium", "asterisk", &[("telecom", 3), ("network", 2), ("lang-c", 2)]),
    ("sangoma", "", &[("telecom", 3), ("network", 1)]),
    ("", "freeswitch", &[("telecom", 3), ("lang-c", 2)]),
    ("", "kamailio", &[("telecom", 3), ("lang-c", 2)]),
    ("", "opensips", &[("telecom", 3), ("lang-c", 2)]),
    ("", "open5gs", &[("telecom", 3), ("lang-c", 2)]),
    ("", "free5gc", &[("telecom", 3), ("lang-go", 2)]),
    ("", "srsran", &[("telecom", 3), ("lang-cpp", 2)]),
    ("", "openairinterface", &[("telecom", 3), ("lang-c", 2)]),
    ("ericsson", "", &[("telecom", 2)]),
    ("nokia", "", &[("telecom", 2)]),
    ("huawei", "", &[("telecom", 1), ("hardware-iot", 1)]),
    ("zte", "", &[("telecom", 2), ("hardware-iot", 1)]),
    ("mitel", "", &[("telecom", 3)]),
    ("avaya", "", &[("telecom", 3)]),
    ("3cx", "", &[("telecom", 3)]),
    ("yealink", "", &[("telecom", 3), ("hardware-iot", 2)]),
    ("grandstream", "", &[("telecom", 3), ("hardware-iot", 2)]),
    ("qualcomm", "", &[("telecom", 1), ("mobile-android", 1), ("lang-c", 1)]),
    ("mediatek", "", &[("telecom", 1), ("mobile-android", 1)]),
    ("samsung", "exynos", &[("telecom", 2), ("mobile-android", 2)]),
    // --- devsecops
    ("hashicorp", "terraform", &[("devsecops", 3), ("lang-go", 2)]),
    ("hashicorp", "vault", &[("devsecops", 3), ("lang-go", 2)]),
    ("hashicorp", "", &[("devsecops", 2), ("lang-go", 1)]),
    ("", "argo_cd", &[("devsecops", 3), ("containers", 2), ("lang-go", 2)]),
    ("", "argo-cd", &[("devsecops", 3), ("containers", 2), ("lang-go", 2)]),
    ("jetbrains", "teamcity", &[("devsecops", 3), ("supply-chain", 2), ("lang-java", 2)]),
    ("", "teamcity", &[("devsecops", 3), ("lang-java", 2)]),
    ("", "jenkins", &[("devsecops", 3)]),
    ("jenkins", "", &[("devsecops", 3)]),
    ("gitlab", "", &[("devsecops", 3)]),
    ("", "gitea", &[("devsecops", 2)]),
    ("", "sonarqube", &[("devsecops", 3), ("lang-java", 1)]),
    ("", "nexus_repository_manager", &[("devsecops", 3), ("supply-chain", 2), ("lang-java", 2)]),
    ("jfrog", "", &[("devsecops", 3), ("supply-chain", 2)]),
    ("", "harbor", &[("devsecops", 2), ("containers", 2)]),
    ("", "drone", &[("devsecops", 2)]),
    ("", "concourse", &[("devsecops", 2)]),
    ("bamboo", "", &[("devsecops", 2)]),
    ("atlassian", "bamboo", &[("devsecops", 3), ("lang-java", 2)]),
    // --- OS / kernel
    ("linux", "linux_kernel", &[("kernel", 3), ("lang-c", 3), ("linux-privesc", 1)]),
    ("", "linux_kernel", &[("kernel", 3), ("lang-c", 3)]),
    ("microsoft", "windows", &[("windows-privesc", 2)]),
    ("microsoft", "windows_server", &[("windows-privesc", 2), ("active-directory", 1)]),
    ("microsoft", "windows_10", &[("windows-privesc", 2)]),
    ("microsoft", "windows_11", &[("windows-privesc", 2)]),
    ("apple", "macos", &[("lang-objective-c", 1)]),
    ("apple", "mac_os_x", &[("lang-objective-c", 1)]),
    ("apple", "iphone_os", &[("mobile-ios", 3)]),
    ("apple", "ipados", &[("mobile-ios", 3)]),
    ("apple", "ios", &[("mobile-ios", 3)]),
    ("apple", "watchos", &[("mobile-ios", 2)]),
    ("google", "android", &[("mobile-android", 3)]),
    ("linux", "", &[("lang-c", 1)]),
    ("redhat", "enterprise_linux", &[("linux-privesc", 1)]),
    ("canonical", "ubuntu_linux", &[("linux-privesc", 1)]),
    ("debian", "debian_linux", &[("linux-privesc", 1)]),
    // --- Windows AD stack
    ("microsoft", "exchange_server", &[("active-directory", 3), ("email", 2), ("web", 1)]),
    ("microsoft", "active_directory", &[("active-directory", 3)]),
    ("microsoft", "netlogon", &[("active-directory", 3)]),
    ("microsoft", "sharepoint", &[("active-directory", 1), ("web", 2), ("lang-csharp", 1)]),
    ("microsoft", ".net", &[("lang-csharp", 2)]),
    ("microsoft", "office", &[("lang-vb", 1)]),
    ("microsoft", "sql_server", &[("databases", 3), ("lang-sql", 1)]),
    // --- Browsers / engines
    ("google", "chrome", &[("browser", 3), ("lang-cpp", 2)]),
    ("google", "chromium", &[("browser", 3), ("lang-cpp", 2)]),
    ("google", "v8", &[("browser", 3), ("lang-cpp", 2), ("type-confusion", 1)]),
    ("mozilla", "firefox", &[("browser", 3), ("lang-cpp", 2), ("lang-rust", 1)]),
    ("mozilla", "thunderbird", &[("email", 2), ("browser", 1)]),
    ("apple", "safari", &[("browser", 3), ("lang-cpp", 1)]),
    ("apple", "webkit", &[("browser", 3), ("lang-cpp", 2)]),
    ("webkitgtk", "", &[("browser", 3), ("lang-cpp", 2)]),
    ("microsoft", "edge", &[("browser", 3), ("lang-cpp", 2)]),
    // --- Crypto libs
    ("openssl", "", &[("crypto", 3), ("lang-c", 2)]),
    ("", "openssl", &[("crypto", 3), ("lang-c", 2)]),
    ("openssh", "", &[("network", 2), ("lang-c", 2)]),
    ("gnupg", "", &[("crypto", 3), ("lang-c", 2)]),
    ("gnutls", "", &[("crypto", 3), ("lang-c", 2)]),
    ("libgcrypt", "", &[("crypto", 3), ("lang-c", 2)]),
    ("mozilla", "nss", &[("crypto", 2), ("lang-c", 2)]),
    ("wolfssl", "", &[("crypto", 3), ("lang-c", 2)]),
    ("mbed", "mbed_tls", &[("crypto", 3), ("lang-c", 2)]),
    ("bouncycastle", "", &[("crypto", 3), ("lang-java", 2)]),
    // --- Web app frameworks / servers
    ("apache", "struts", &[("web", 3), ("lang-java", 3), ("code-injection", 1)]),
    ("apache", "struts2", &[("web", 3), ("lang-java", 3), ("code-injection", 1)]),
    ("apache", "log4j", &[("lang-java", 3), ("code-injection", 2)]),
    ("apache", "http_server", &[("web", 3), ("lang-c", 2)]),
    ("apache", "tomcat", &[("web", 3), ("lang-java", 3)]),
    ("apache", "activemq", &[("network", 2), ("lang-java", 2), ("deserialization", 1)]),
    ("apache", "kafka", &[("lang-java", 2)]),
    ("apache", "commons", &[("lang-java", 2), ("deserialization", 1)]),
    ("vmware", "spring_framework", &[("web", 2), ("lang-java", 3)]),
    ("pivotal", "spring_framework", &[("web", 2), ("lang-java", 3)]),
    ("", "spring_boot", &[("web", 2), ("lang-java", 3)]),
    ("djangoproject", "django", &[("web", 3), ("lang-python", 3)]),
    ("", "django", &[("web", 3), ("lang-python", 3)]),
    ("", "flask", &[("web", 3), ("lang-python", 3)]),
    ("palletsprojects", "", &[("web", 2), ("lang-python", 2)]),
    ("rubyonrails", "rails", &[("web", 3), ("lang-ruby", 3)]),
    ("", "ruby_on_rails", &[("web", 3), ("lang-ruby", 3)]),
    ("nodejs", "node.js", &[("lang-nodejs", 3), ("lang-javascript", 1)]),
    ("", "node.js", &[("lang-nodejs", 3)]),
    ("expressjs", "", &[("web", 2), ("lang-nodejs", 2)]),
    ("php", "php", &[("lang-c", 2), ("web", 1)]),
    ("laravel", "", &[("web", 2), ("lang-php", 3)]),
    ("symfony", "", &[("web", 2), ("lang-php", 3)]),
    ("nginx", "", &[("web", 2), ("lang-c", 2)]),
    ("f5", "nginx", &[("web", 2), ("lang-c", 2)]),
    ("haproxy", "", &[("web", 2), ("lang-c", 2)]),
    ("", "jenkins", &[("supply-chain", 3), ("web", 2), ("lang-java", 2), ("lang-groovy", 1)]),
    ("jenkins", "", &[("supply-chain", 3), ("web", 2), ("lang-java", 2), ("lang-groovy", 1)]),
    ("gitlab", "", &[("supply-chain", 3), ("web", 2), ("lang-ruby", 1)]),
    ("", "gitea", &[("supply-chain", 2), ("web", 2), ("lang-go", 2)]),
    ("atlassian", "confluence", &[("web", 3), ("lang-java", 2)]),
    ("atlassian", "jira", &[("web", 3), ("lang-java", 2)]),
    ("atlassian", "bitbucket", &[("supply-chain", 2), ("web", 2), ("lang-java", 1)]),
    // --- CMS
    ("wordpress", "wordpress", &[("cms", 3), ("web", 2), ("lang-php", 2)]),
    ("", "wordpress", &[("cms", 3), ("web", 2), ("lang-php", 2)]),
    ("drupal", "drupal", &[("cms", 3), ("web", 2), ("lang-php", 2)]),
    ("", "drupal", &[("cms", 3), ("web", 2), ("lang-php", 2)]),
    ("joomla", "joomla", &[("cms", 3), ("web", 2), ("lang-php", 2)]),
    ("", "joomla", &[("cms", 3), ("web", 2), ("lang-php", 2)]),
    ("magento", "", &[("cms", 2), ("web", 2), ("lang-php", 2)]),
    ("typo3", "", &[("cms", 2), ("web", 2), ("lang-php", 2)]),
    ("", "moodle", &[("web", 2), ("lang-php", 2)]),
    ("phpmyadmin", "", &[("web", 2), ("lang-php", 2), ("databases", 1)]),
    // --- VPN / edge appliances
    ("fortinet", "", &[("vpn-edge", 3), ("network", 2)]),
    ("", "fortios", &[("vpn-edge", 3), ("network", 2)]),
    ("", "fortigate", &[("vpn-edge", 3), ("network", 2)]),
    ("ivanti", "", &[("vpn-edge", 3), ("network", 2)]),
    ("", "pulse_connect_secure", &[("vpn-edge", 3), ("network", 2)]),
    ("citrix", "", &[("vpn-edge", 3), ("network", 2)]),
    ("", "netscaler", &[("vpn-edge", 3), ("network", 2)]),
    ("", "gateway", &[("vpn-edge", 1)]),
    ("paloaltonetworks", "", &[("vpn-edge", 3), ("network", 2)]),
    ("", "pan-os", &[("vpn-edge", 3), ("network", 2)]),
    ("", "globalprotect", &[("vpn-edge", 3), ("network", 2)]),
    ("f5", "big-ip", &[("vpn-edge", 3), ("network", 2)]),
    ("sonicwall", "", &[("vpn-edge", 3), ("network", 2)]),
    ("cisco", "adaptive_security_appliance", &[("vpn-edge", 3), ("network", 2)]),
    ("cisco", "asa", &[("vpn-edge", 3), ("network", 2)]),
    ("cisco", "ios", &[("network", 3), ("hardware-iot", 1)]),
    ("cisco", "", &[("network", 2)]),
    ("juniper", "", &[("network", 2), ("vpn-edge", 1)]),
    ("checkpoint", "", &[("vpn-edge", 2), ("network", 2)]),
    ("zyxel", "", &[("hardware-iot", 2), ("vpn-edge", 1), ("network", 1)]),
    // --- Virtualization
    ("vmware", "esxi", &[("virtualization", 3), ("lang-c", 1)]),
    ("vmware", "vcenter_server", &[("virtualization", 3), ("web", 1)]),
    ("vmware", "workstation", &[("virtualization", 3)]),
    ("vmware", "fusion", &[("virtualization", 3)]),
    ("vmware", "", &[("virtualization", 2)]),
    ("microsoft", "hyper-v", &[("virtualization", 3)]),
    ("oracle", "vm_virtualbox", &[("virtualization", 3)]),
    ("", "virtualbox", &[("virtualization", 3)]),
    ("qemu", "", &[("virtualization", 3), ("lang-c", 2)]),
    ("", "qemu", &[("virtualization", 3), ("lang-c", 2)]),
    ("xen", "", &[("virtualization", 3), ("lang-c", 2)]),
    // --- Containers
    ("docker", "", &[("containers", 3)]),
    ("", "docker", &[("containers", 3)]),
    ("", "containerd", &[("containers", 3), ("lang-go", 2)]),
    ("", "runc", &[("containers", 3), ("lang-go", 2)]),
    ("kubernetes", "", &[("containers", 3), ("lang-go", 2)]),
    ("", "kubernetes", &[("containers", 3), ("lang-go", 2)]),
    ("", "moby", &[("containers", 2), ("lang-go", 2)]),
    ("hashicorp", "", &[("cloud", 1), ("lang-go", 2)]),
    // --- Cloud / infra
    ("amazon", "", &[("cloud", 2)]),
    ("", "aws", &[("cloud", 2)]),
    ("microsoft", "azure", &[("cloud", 2)]),
    ("", "terraform", &[("cloud", 1), ("lang-go", 1)]),
    ("", "kibana", &[("web", 2), ("lang-javascript", 1)]),
    ("elastic", "elasticsearch", &[("databases", 2), ("lang-java", 2)]),
    ("elasticsearch", "", &[("databases", 2), ("lang-java", 2)]),
    // --- Databases
    ("oracle", "mysql", &[("databases", 3), ("lang-cpp", 1)]),
    ("", "mysql", &[("databases", 3)]),
    ("", "mariadb", &[("databases", 3)]),
    ("postgresql", "", &[("databases", 3), ("lang-c", 2)]),
    ("", "postgresql", &[("databases", 3), ("lang-c", 2)]),
    ("mongodb", "", &[("databases", 3), ("lang-cpp", 1)]),
    ("", "mongodb", &[("databases", 3)]),
    ("redis", "", &[("databases", 3), ("lang-c", 2)]),
    ("", "redis", &[("databases", 3), ("lang-c", 2)]),
    ("", "sqlite", &[("databases", 2), ("lang-c", 2)]),
    ("oracle", "database", &[("databases", 3), ("lang-sql", 1)]),
    ("", "influxdb", &[("databases", 2), ("lang-go", 1)]),
    ("", "couchdb", &[("databases", 2), ("lang-erlang", 1)]),
    // --- Email
    ("exim", "", &[("email", 3), ("lang-c", 2)]),
    ("", "exim", &[("email", 3), ("lang-c", 2)]),
    ("postfix", "", &[("email", 3), ("lang-c", 2)]),
    ("", "sendmail", &[("email", 3), ("lang-c", 2)]),
    ("", "dovecot", &[("email", 2), ("lang-c", 2)]),
    ("zimbra", "", &[("email", 3), ("web", 2), ("lang-java", 1)]),
    ("", "zimbra_collaboration", &[("email", 3), ("web", 2)]),
    ("", "roundcube", &[("email", 3), ("web", 2), ("lang-php", 2)]),
    ("roundcube", "", &[("email", 3), ("web", 2), ("lang-php", 2)]),
    ("", "horde", &[("email", 2), ("web", 2), ("lang-php", 2)]),
    // --- ICS / SCADA
    ("siemens", "", &[("ics-scada", 3), ("hardware-iot", 1)]),
    ("schneider-electric", "", &[("ics-scada", 3)]),
    ("schneider_electric", "", &[("ics-scada", 3)]),
    ("rockwellautomation", "", &[("ics-scada", 3)]),
    ("rockwell", "", &[("ics-scada", 3)]),
    ("moxa", "", &[("ics-scada", 2), ("hardware-iot", 2)]),
    ("mitsubishielectric", "", &[("ics-scada", 3)]),
    ("", "scada", &[("ics-scada", 3)]),
    // --- Hardware / IoT
    ("hikvision", "", &[("hardware-iot", 3), ("network", 1)]),
    ("dahua", "", &[("hardware-iot", 3), ("network", 1)]),
    ("tp-link", "", &[("hardware-iot", 3), ("network", 1)]),
    ("tplink", "", &[("hardware-iot", 3)]),
    ("d-link", "", &[("hardware-iot", 3), ("network", 1)]),
    ("dlink", "", &[("hardware-iot", 3)]),
    ("netgear", "", &[("hardware-iot", 3), ("network", 1)]),
    ("mikrotik", "", &[("hardware-iot", 2), ("network", 2)]),
    ("", "routeros", &[("hardware-iot", 2), ("network", 2)]),
    ("qnap", "", &[("hardware-iot", 2), ("network", 1)]),
    ("synology", "", &[("hardware-iot", 2), ("network", 1)]),
    ("asus", "", &[("hardware-iot", 2)]),
    ("tenda", "", &[("hardware-iot", 3)]),
    ("totolink", "", &[("hardware-iot", 3)]),
    ("ubiquiti", "", &[("hardware-iot", 2), ("network", 1)]),
    // --- AI / ML
    ("", "tensorflow", &[("ai-ml", 3), ("lang-python", 2), ("lang-cpp", 1)]),
    ("tensorflow", "", &[("ai-ml", 3), ("lang-python", 2)]),
    ("", "pytorch", &[("ai-ml", 3), ("lang-python", 2)]),
    ("pytorch", "", &[("ai-ml", 3), ("lang-python", 2)]),
    ("", "langchain", &[("ai-ml", 3), ("lang-python", 2)]),
    ("langchain", "", &[("ai-ml", 3), ("lang-python", 2)]),
    ("", "llama_index", &[("ai-ml", 3), ("lang-python", 2)]),
    ("", "ollama", &[("ai-ml", 3), ("lang-go", 2)]),
    ("huggingface", "", &[("ai-ml", 3), ("lang-python", 2)]),
    ("", "transformers", &[("ai-ml", 2), ("lang-python", 2)]),
    ("", "mlflow", &[("ai-ml", 3), ("lang-python", 2), ("web", 1)]),
    ("", "gradio", &[("ai-ml", 2), ("lang-python", 2), ("web", 1)]),
    ("", "ray", &[("ai-ml", 2), ("lang-python", 2)]),
    // --- Media parsers (stego overlap)
    ("", "imagemagick", &[("stego", 2), ("lang-c", 2)]),
    ("imagemagick", "", &[("stego", 2), ("lang-c", 2)]),
    ("", "libpng", &[("stego", 2), ("lang-c", 2)]),
    ("", "libjpeg", &[("stego", 2), ("lang-c", 2)]),
    ("", "libtiff", &[("stego", 2), ("lang-c", 2)]),
    ("", "ffmpeg", &[("stego", 2), ("lang-c", 2)]),
    ("", "exiftool", &[("stego", 2), ("forensics", 1), ("lang-perl", 2)]),
    ("", "poppler", &[("stego", 1), ("lang-cpp", 2)]),
    ("", "ghostscript", &[("stego", 1), ("lang-c", 2), ("code-injection", 1)]),
    ("artifex", "ghostscript", &[("lang-c", 2), ("code-injection", 1)]),
    // --- Blockchain
    ("", "go-ethereum", &[("blockchain", 3), ("lang-go", 2)]),
    ("ethereum", "", &[("blockchain", 3)]),
    ("", "bitcoin", &[("blockchain", 3), ("lang-cpp", 1)]),
    // --- Network / misc daemons
    ("isc", "bind", &[("network", 3), ("lang-c", 2)]),
    ("isc", "dhcp", &[("network", 2), ("lang-c", 2)]),
    ("samba", "", &[("network", 3), ("active-directory", 1), ("lang-c", 2)]),
    ("", "samba", &[("network", 3), ("lang-c", 2)]),
    ("", "openvpn", &[("vpn-edge", 2), ("network", 2), ("lang-c", 1)]),
    ("", "strongswan", &[("vpn-edge", 1), ("network", 2)]),
    ("", "squid", &[("web", 2), ("network", 1), ("lang-cpp", 2)]),
    ("", "curl", &[("network", 2), ("lang-c", 2)]),
    ("haxx", "curl", &[("network", 2), ("lang-c", 2)]),
    ("", "wireshark", &[("network", 2), ("forensics", 1), ("lang-c", 2)]),
    ("gnu", "", &[("lang-c", 1)]),
    ("", "sudo", &[("linux-privesc", 3), ("privesc", 1), ("lang-c", 2)]),
    ("", "polkit", &[("linux-privesc", 3), ("privesc", 1), ("lang-c", 2)]),
    ("", "glibc", &[("linux-privesc", 1), ("lang-c", 3)]),
    ("", "systemd", &[("linux-privesc", 1), ("lang-c", 2)]),
    ("", "busybox", &[("hardware-iot", 1), ("lang-c", 2)]),
    ("", "grafana", &[("web", 2), ("lang-go", 2)]),
    ("", "prometheus", &[("cloud", 1), ("lang-go", 2)]),
];

fn product_signals(vendor: &str, product: &str) -> Vec<(&'static str, i32)> {
    let mut out: Vec<(&'static str, i32)> = Vec::new();
    for (vreq, preq, sig) in PRODUCTS {
        let v_ok = vreq.is_empty() || (!vendor.is_empty() && vendor.contains(vreq));
        let p_ok = preq.is_empty() || (!product.is_empty() && product.contains(preq));
        // Require at least one non-empty matched field so empty/empty never fires.
        let fired = match (vreq.is_empty(), preq.is_empty()) {
            (false, false) => v_ok && p_ok,
            (false, true) => v_ok,
            (true, false) => p_ok,
            (true, true) => false,
        };
        if fired {
            for s in *sig {
                out.push(*s);
            }
        }
    }
    out
}

fn target_sw_signals(target_sw: &str) -> Vec<(&'static str, i32)> {
    if target_sw.is_empty() {
        return Vec::new();
    }
    let t = target_sw;
    let mut out: Vec<(&'static str, i32)> = Vec::new();
    let mut push = |s: &'static str, n: i32| out.push((s, n));
    match t {
        "wordpress" => {
            push("cms", 3);
            push("web", 2);
            push("lang-php", 2);
        }
        "drupal" | "joomla" => {
            push("cms", 3);
            push("web", 2);
            push("lang-php", 2);
        }
        "node.js" | "nodejs" => {
            push("lang-nodejs", 3);
            push("web", 1);
        }
        "python" => push("lang-python", 3),
        "ruby" => push("lang-ruby", 3),
        "php" => {
            push("lang-php", 3);
            push("web", 1);
        }
        ".net" | "asp.net" => push("lang-csharp", 3),
        "java" => push("lang-java", 3),
        "android" => push("mobile-android", 3),
        "iphone_os" | "ios" | "ipados" => push("mobile-ios", 3),
        "jenkins" => {
            push("supply-chain", 2);
            push("lang-java", 1);
        }
        _ => {}
    }
    out
}

// --------------------------------------------------------------------------
// OSV ecosystem -> language
// --------------------------------------------------------------------------

fn ecosystem_signals(eco: &str) -> Vec<(&'static str, i32)> {
    // eco already lowercased; OSV uses forms like "pypi", "npm", "maven".
    let base = eco.split(':').next().unwrap_or(eco).trim();
    let mut out: Vec<(&'static str, i32)> = Vec::new();
    match base {
        "pypi" => out.push(("lang-python", 3)),
        "npm" => {
            out.push(("lang-javascript", 3));
            out.push(("lang-nodejs", 2));
        }
        "maven" => out.push(("lang-java", 3)),
        "go" => out.push(("lang-go", 3)),
        "crates.io" => out.push(("lang-rust", 3)),
        "nuget" => out.push(("lang-csharp", 3)),
        "packagist" => {
            out.push(("lang-php", 3));
            out.push(("web", 1));
        }
        "rubygems" => out.push(("lang-ruby", 3)),
        "pub" => out.push(("lang-dart", 3)),
        "hex" => out.push(("lang-elixir", 3)),
        "hackage" => out.push(("lang-haskell", 3)),
        "cran" => out.push(("lang-r", 3)),
        "swifturl" => out.push(("lang-swift", 3)),
        "julia" => out.push(("lang-julia", 3)),
        "opam" => out.push(("lang-ocaml", 3)),
        "github actions" => out.push(("supply-chain", 3)),
        "vscode" => {
            out.push(("supply-chain", 2));
            out.push(("lang-typescript", 2));
        }
        "conan" => out.push(("lang-cpp", 2)),
        "pub.dev" => out.push(("lang-dart", 3)),
        _ => {}
    }
    out
}

// --------------------------------------------------------------------------
// Exploit-DB platform -> signals
// --------------------------------------------------------------------------

fn edb_signals(plat: &str) -> Vec<(&'static str, i32)> {
    let mut out: Vec<(&'static str, i32)> = Vec::new();
    match plat {
        "php" => {
            out.push(("web", 2));
            out.push(("lang-php", 2));
        }
        "asp" | "aspx" => {
            out.push(("web", 2));
            out.push(("lang-csharp", 1));
        }
        "jsp" | "java" => {
            out.push(("web", 2));
            out.push(("lang-java", 2));
        }
        "cgi" | "perl" => {
            out.push(("web", 1));
            out.push(("lang-perl", 2));
        }
        "python" => out.push(("lang-python", 2)),
        "ruby" => out.push(("lang-ruby", 2)),
        "nodejs" => {
            out.push(("lang-nodejs", 2));
            out.push(("web", 1));
        }
        "hardware" => out.push(("hardware-iot", 2)),
        "android" => out.push(("mobile-android", 2)),
        "ios" => out.push(("mobile-ios", 2)),
        _ => {
            if plat.starts_with("windows") {
                out.push(("windows-privesc", 1));
            } else if plat.starts_with("linux") {
                out.push(("linux-privesc", 1));
            }
        }
    }
    out
}

// --------------------------------------------------------------------------
// Metasploit path -> signals
// --------------------------------------------------------------------------

fn msf_signals(path: &str) -> Vec<(&'static str, i32)> {
    let mut out: Vec<(&'static str, i32)> = Vec::new();
    if path.starts_with("exploit/windows/local/") {
        out.push(("windows-privesc", 2));
    }
    if path.starts_with("exploit/linux/local/") {
        out.push(("linux-privesc", 2));
    }
    if path.contains("/http/") || path.contains("/webapp/") {
        out.push(("web", 2));
    }
    if path.contains("/browser/") || path.contains("multi/browser") {
        out.push(("browser", 2));
    }
    if path.contains("/smb/") || path.contains("/ssh/") || path.contains("/ftp/")
        || path.contains("/telnet/") || path.contains("/snmp/")
    {
        out.push(("network", 2));
    }
    if path.starts_with("exploit/android/") {
        out.push(("mobile-android", 2));
    }
    if path.starts_with("exploit/apple_ios/") || path.contains("/ios/") {
        out.push(("mobile-ios", 2));
    }
    if path.contains("/scada/") {
        out.push(("ics-scada", 2));
    }
    if path.contains("kerberos") || path.contains("/ldap/") {
        out.push(("active-directory", 2));
    }
    out
}
