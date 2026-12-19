# KNX IP 网关调试助手 (`knx-debug-tool`)

> **版本**：`v2.2` | **平台**：Windows 10 / 11 | **语言**：Python 3.10+ (`tkinter` / `ttk`)  
> 专为智能照明与楼宇自控 **KNXnet/IP** 现场调试、弱电井配网、ETS 工程导表、全楼层网关巡检及远程控制联调打造的轻量级桌面工具。

---

## 目录

- [核心亮点](#核心亮点)
- [功能模块详解](#功能模块详解)
- [项目结构与模块架构](#项目结构与模块架构)
- [环境要求与快速开始](#环境要求与快速开始)
- [打包为单文件绿色版 EXE](#打包为单文件绿色版-exe)
- [现场调试标准操作流程 (SOP)](#现场调试标准操作流程-sop)
- [Windows 底层关键技术实现](#windows-底层关键技术实现)
- [常见问题排查 (FAQ)](#常见问题排查-faq)
- [后续演进方向](#后续演进方向)

---

## 核心亮点

- **零第三方抓包依赖**：无需安装 Wireshark 或 Npcap，直接调用 Windows 系统内置 `pktmon` 抓取 ARP / DHCP / KNXnet/IP 报文，5 秒自动揪出未知静态 IP 网关的真实 IP 与默认网关。
- **单文件绿色运行**：运行时除 `openpyxl`（用于 Excel 读写）外全部基于 Python 标准库，可通过 PyInstaller 一键打包为单文件 `.exe`，内置 UAC 自动提权。
- **彻底规避中文 Windows 网卡名乱码**：所有 `netsh` 与 PowerShell 网络操作均基于数字接口索引 `ifIndex` 执行，100% 稳定。
- **内置双 Socket DHCP 服务器 (RFC 2131)**：同时监听 `0.0.0.0:67`（接收全网广播）并绑定指定有线网卡 IP 发送回复，确保只对直连网关生效、不污染办公 Wi-Fi。
- **防代理 TUN 假 Ping 通**：自动检测 Clash / Mihomo / Meta / sing-box / Wintun 等代理虚拟网卡，巡检时严格校验回复源 IP + `TTL=` + `UDP 3671` KNXnet/IP 隧道握手，彻底杜绝代理劫持导致的“假在线”。
- **通用 ETS5 / ETS6 `.knxproj` 解析与加密工程支持**：支持未加密与密码保护工程（ETS5 ZipCrypto / ETS6 PBKDF2-AES 弹窗解密），自动导出带样式的 4 Sheet 规范点表 Excel 并联动批量巡检与远程控制。
- **跨项目自动适配 KNX 远程控制与总线监听**：导入任意 `.knxproj` 自动生成楼层群组树，按执行器通道与 `Write` / `Read+Transmit` 标志位自动配对控制与反馈地址，支持开关 (`1.001`)、调光 (`5.001`)、场景 (`17.001/18.001`)、窗帘 (`1.008/1.009`) 与传感器 (`9.xxx`) 实时控制回显，内置 9600bps 限流队列与默认安全只读模式。

---

## 功能模块详解

### 0. 顶部全局网卡控制栏
- **网卡枚举与自动优选**：自动列出本机全部物理与虚拟网卡（显示 `ifIndex`、名称、状态、速率、MAC、DHCP 状态、网关及全部 IPv4 地址），优先选中「以太网 / Ethernet」有线网卡。
- **防火墙一键管理**：一键放行入站 `UDP 67/68 (DHCP)` 与 `UDP 3671 (KNXnet/IP)`，调试完毕可一键清理临时防火墙规则。
- **Wi-Fi 快捷开关**：进弱电井前一键禁用 Wi-Fi，防止 `224.0.23.12:3671` KNX 组播走错网卡；调试结束一键恢复。
- **代理 TUN 实时预警**：检测到代理虚拟网卡处于 `Up` 状态时，在顶部高亮显示警告徽章。

### 1. 网卡与多 IP 配置 (`Page 1`)
- **配置备份与一键恢复**：修改网卡前点击「备份当前配置」保存至程序同目录 `nic_backup.json`，调试完成后点击「恢复原配置」无损还原（含多 IP 与 DHCP 状态）。
- **主静态 IP 设置**：默认不填写默认网关，避免抢占无线外网路由。
- **单网卡多 IP 挂载**：支持为同一有线网卡同时绑定多个网段 IP（如同时挂 `192.168.10.200/24` 与 `172.17.1.200/24`），并提供常用调试网段快捷追加按钮。刷写网关新 IP 后无需改电脑 IP 即可直接验证连通性。
- **单点连通性测试**：支持 ICMP Ping 与 KNXnet/IP `UDP 3671` 隧道握手（`CONNECT_REQUEST` → `CONNECT_RESPONSE` → `DISCONNECT_REQUEST`），返回分配的通道号与隧道物理地址。

### 2. 抓包识别 & KNX 发现 (`Page 2`)
- **KNXnet/IP 组播搜索**：从当前网卡所有 IP 向 `224.0.23.12:3671` 发送 `SEARCH_REQUEST (0x0201)`，解析 `SEARCH_RESPONSE (0x0202)` 中的设备名称、KNX 物理地址、IP、端口、MAC 与序列号。
- **内置 `pktmon` 抓包识别未知固定 IP**：网线直连未知静态 IP 设备后抓包 3~20 秒，自动过滤 Wi-Fi `BSSID` 与丢弃包，提取设备 MAC、真实 IP 及正在 ARP 探测的默认网关；支持**一键为本机追加同网段调试 IP 并自动 Ping**。

### 3. 本机 DHCP 服务器 (`Page 3`)
- 适用于出厂默认 DHCP 模式、且现场无 DHCP 服务器的 KNX IP 网关直连配网。
- 支持**按当前网卡 IP 一键自动填充地址池**（默认分配 `.210 ~ .220`）。
- 实时展示已分配租约表（网关 MAC、临时 IP、主机名、状态 `OFFERED` / `已分配 (ACK)`、分配时间），支持对选中租约一键 Ping 或 KNX 隧道握手测试。

### 4. 工程导表 & 网关批量巡检 (`Page 4`)
- **`.knxproj` 通用解析与导出**：支持任意未加密的 ETS5 / ETS6 工程文件，自动识别三段式 (`ThreeLevel`)、两段式 (`TwoLevel`)、自由式 (`Free`) 群组地址格式与常见 DPT 数据类型，导出包含 4 个工作表的规范 Excel：
  1. `项目概览`：项目基础信息、厂商列表、网关/设备/群组地址数量及点位类型统计。
  2. `KNX_IP网关配置`：区域、楼层/支线、物理地址、隧道附加地址、型号、IP/掩码/网关、MAC、序列号、安全加密状态、ETS 下载状态与最后下载时间。
  3. `群组地址表(点表)`：主/中间群组、群组地址、十进制地址、点位名称、自动推断的点位类型（开关/调光/场景/反馈）、DPT 编码与取值说明、关联支线及绑定的设备通信对象。
  4. `拓扑设备清单`：全项目所有 KNX 设备的物理地址、型号、订货号、IP/MAC 与下载状态。
- **全楼层并发批量巡检**：支持从 `.knxproj`、已导出 Excel 或手动输入批量加载网关清单，使用 12 线程并发检测 ICMP Ping 延迟与 KNX 3671 隧道，严格按三态着色统计，并支持一键导出 Excel 巡检报告：
  - **绿色（在线）**：Ping 通且 3671 隧道握手成功（或 3671 隧道直接握手成功）。
  - **橙色（仅 Ping 通 / 疑似劫持）**：Ping 通但 3671 隧道不通（常见于代理 TUN 劫持或非 KNX 设备），**不计入在线数**。
  - **红色（离线）**：Ping 与 3671 均超时。

### 5. 远程控制 & 总线监听 (`Page 5`)
- **跨项目零配置自动适配**：与 Page 4 共享导入的 `.knxproj`，自动兼容三级 (`ThreeLevel`) / 二级 (`TwoLevel`) / 自由 (`Free`) 群组格式；当 `GroupAddress` 的 DPT 留空时自动回溯执行器 `ComObject` 的 DPT 与 `ObjectSize` 推导。
- **拓扑与标志位自动配对**：不依赖命名规则，基于同一执行器同一通道的 `Write`（控制）与 `Read+Transmit`（反馈）标志位自动合二为一显示带亮灭状态灯的卡片。
- **按 DPT 自动渲染控件**：`1.001` 开关 + 状态灯、`5.001` 0%~100% 调光滑块（松手发报防洪泛）、`17.001/18.001` 场景一键触发（自动处理 0~63 报文偏移）、`1.008/1.009` 窗帘升降开合、`9.xxx` 传感器只读实时回显。
- **多网关自动路由与工程边界保护**：
  - 支持「自动按支线 Tunneling」「指定单一网关 Tunneling」「组播 Routing (`224.0.23.12`)」三模式，每台网关仅占用 1 条长连接隧道并定时 45 秒心跳保活，退出自动断开释放。
  - 默认开启 **「安全模式 / 仅监听」** 底层拦截写操作防误触；内置 **9600bps 总线发送队列限流**（默认 `80ms/帧`，可调 `40~250ms`）。
- **实时总线监听台 & 手动发报条**：实时抓显并按工程点表自动反查点位名称与 DPT 解码，支持未导入工程时手动输入任意 GA / DPT 直接收发调试。

### 6. 命令行辅助工具 (`scripts/`)
- [`scripts/export_knx_excel.py`](scripts/export_knx_excel.py)：无 GUI 环境下快速解析 `.knxproj` 并导出 Excel 点表。
- [`scripts/run_dhcp_cli.py`](scripts/run_dhcp_cli.py)：无 GUI 环境下直接启动双 Socket 轻量级 DHCP 服务器。

---

## 项目结构与模块架构

```text
knx-debug-tool/
├── app.py                      # tkinter/ttk 桌面主程序入口与 5 大页面 UI 编排 (v2.2)
├── net_utils.py                # Windows 网卡枚举、ifIndex 多 IP 配置、备份恢复、防火墙与严格 Ping
├── knx_discovery.py            # KNXnet/IP 组播搜索、3671 隧道握手测试、Windows pktmon 无依赖抓包
├── knx_project_parser.py       # 通用 ETS5/ETS6 .knxproj 解析（含加密解密、控制/反馈自动配对）与 Excel 导出
├── knx_client.py               # 纯标准库 KNXnet/IP Tunneling/Routing 客户端、DPT 编解码、限流队列与安全模式
├── knx_control_panel.py        # 页签 5：自适应远程控制面板与实时 KNX 总线报文监听台
├── dhcp_server.py              # 双 Socket RFC 2131 轻量级 DHCP 服务器引擎
├── tests/                      # pytest 自动化测试套件（含本地模拟 KNXnet/IP 网关服务器）
├── assets/                     # 应用图标与品牌视觉资源 (app_icon.ico, logo_*.png, emblem_32.png)
├── scripts/
│   ├── export_knx_excel.py     # 命令行版 .knxproj 导表工具
│   └── run_dhcp_cli.py         # 命令行版双 Socket DHCP 服务工具
├── KNX_IP_Debug_Tool.spec      # PyInstaller 单文件打包配置（内置 UAC 提权）
├── build.ps1                   # PowerShell 一键打包脚本
├── requirements.txt            # Python 依赖清单
├── 使用说明.txt                 # 简洁版现场使用说明
└── README.md                   # 项目完整技术文档（本文件）
```

```mermaid
flowchart TB
    UI["app.py (Tkinter/TTK GUI 主程序)"]
    CLI1["scripts/export_knx_excel.py"]
    CLI2["scripts/run_dhcp_cli.py"]

    NET["net_utils.py\n(网卡/多IP/防火墙/备份/Ping)"]
    DISC["knx_discovery.py\n(组播发现/3671隧道/pktmon抓包)"]
    DHCP["dhcp_server.py\n(双Socket RFC2131 DHCP)"]
    PARSE["knx_project_parser.py\n(ETS5/6解析 & Excel导出)"]

    OS["Windows 底层能力\nnetsh / PowerShell / pktmon / WinSock"]

    UI --> NET
    UI --> DISC
    UI --> DHCP
    UI --> PARSE
    CLI1 --> PARSE
    CLI2 --> DHCP

    DISC --> NET
    NET --> OS
    DISC --> OS
    DHCP --> OS
```

---

## 环境要求与快速开始

### 环境要求
- **操作系统**：Windows 10 / Windows 11（因涉及 `netsh`、`Get-NetAdapter`、`pktmon` 等 Windows 原生能力）
- **Python 版本**：Python 3.10 及以上（推荐 Python 3.12）
- **运行权限**：修改 IP、开关网卡、配置防火墙、监听 UDP 67 端口以及 `pktmon` 抓包均需**管理员权限**

### 1. 克隆仓库并安装依赖

```powershell
git clone https://github.com/BG6WEZ/knx-debug-tool.git
cd knx-debug-tool
pip install -r requirements.txt
```

### 2. 启动桌面端 GUI（请使用管理员 PowerShell）

```powershell
python app.py
```

### 3. 使用命令行辅助工具

**导出 `.knxproj` 点表 Excel：**
```powershell
python scripts/export_knx_excel.py path/to/project.knxproj
# 或指定输出路径
python scripts/export_knx_excel.py path/to/project.knxproj -o output.xlsx
```

**命令行启动直连 DHCP 服务（需管理员权限，且先放行防火墙 UDP 67/68）：**
```powershell
python scripts/run_dhcp_cli.py --server-ip 192.168.10.200 --pool-start 192.168.10.210 --pool-end 192.168.10.220 --mask 255.255.255.0 --gateway 192.168.10.1
```

---

## 打包为单文件绿色版 EXE

安装 PyInstaller 后，直接运行项目根目录的打包脚本：

```powershell
pip install pyinstaller
.\build.ps1
```

或手动执行：

```powershell
pyinstaller --noconfirm --clean KNX_IP_Debug_Tool.spec
```

打包完成后生成 `dist\KNX_IP_Debug_Tool.exe`（已配置 `uac_admin=True`，双击运行自动弹出 UAC 提权提示，并已排除 `numpy` / `pandas` / `PIL` 以减小体积）。

---

## 现场调试标准操作流程 (SOP)

### 进弱电井前准备
1. 以管理员身份运行本工具，确认顶部已选中**有线网卡（以太网）**。
2. 在「网卡与多 IP 配置」页点击 **「备份当前配置」**，将原网卡配置保存至 `nic_backup.json`。
3. 点击顶部 **「放行防火墙」**（放行 UDP 67/68 与 3671）。
4. 点击顶部 **「禁用 Wi-Fi」**，并检查是否出现 **「⚠ 代理TUN已开启」** 警告；如有，务必先关闭代理软件的 TUN 模式。

### 场景 A：网线直连未知固定 IP 的 KNX IP 网关
1. 切换至 **「抓包识别 & KNX 发现」**，点击 **「开始抓包识别默认 IP」**（默认 5 秒）。
2. 若列表中出现 `Request who-has <网关IP> tell <设备IP>` 的 ARP 特征，说明设备已配置静态 IP。
3. 选中该记录，点击 **「一键追加同网段 IP 并 Ping」**，工具会自动给本机有线网卡追加同 `/24` 网段辅助 IP（如 `.200`）并测试连通。
4. 点击 **「开始组播搜索」** 即可获取设备名、物理地址与序列号，并测试 3671 隧道握手。

### 场景 B：网关处于出厂默认 DHCP 模式
1. 若抓包结果出现 `DHCP 请求 (UDP 67/68)`，切换至 **「本机 DHCP 服务器」**。
2. 先确保有线网卡已配好静态 IP，点击 **「按当前网卡自动填充」** → **「启动 DHCP 服务」**。
3. 将 KNX IP 网关断电重启（或拔插网线），几秒内租约表即可出现分配好的临时 IP。

### 场景 C：ETS6 给 KNX IP 路由器刷写物理地址与目标固定 IP（避坑指南）
1. **双 IP 准备**：先在「网卡与多 IP 配置」中给有线网卡同时挂载「网关当前网段 IP」与「网关目标网段 IP」。
2. **总线接口选择**：在 ETS 总线接口中优先选择电脑有线网卡的 **IP 路由 (`以太网 224.0.23.12`)**，或使用 **KNX/USB 接口从 TP 总线端下载**。
   > **注意**：避免使用 IP 路由器自身的 Tunneling 接口给自己刷写物理地址或修改 IP（跨支线时编程键可能无响应，且改 IP 后隧道会立即断开）。
3. **严格遵守下载顺序**：
   - 第一步：右键路由器 → **「下载 → 下载物理地址」**，按下设备面板编程键（确认红灯常亮），等待红灯自动熄灭、地址从 `15.15.0` 变为目标物理地址（如 `1.1.0`）。
   - 第二步：物理地址下载完成后，再右键 → **「下载 → 下载应用程序」** 刷入目标静态 IP。
4. 刷写完成后，利用之前挂好的目标网段辅助 IP 直接在工具中 Ping 与测试 3671 隧道。

### 场景 D：全楼层批量巡检与验收
1. 切换至 **「工程导表 & 批量巡检」**，点击 **「导入 .knxproj 文件」**（或从 Excel 导入网关清单）。
2. 勾选 **「检测 KNX 隧道 (3671)」**（若多网卡环境可勾选「绑定当前网卡源IP发包」），点击 **「开始批量巡检」**。
3. 巡检完成后点击 **「导出巡检报告」** 保存带时间戳的 Excel 验收报告。

---

## Windows 底层关键技术实现

| 技术痛点 | 本项目实现方案 | 所在模块 |
| :--- | :--- | :--- |
| 中文 Windows 下 `netsh name="以太网"` 易因 UTF-8/GBK 编码导致失败 | 统一使用 `Get-NetAdapter` 获取数字 `ifIndex`，所有 `netsh` 指令传 `name=<ifIndex>` | [`net_utils.py`](net_utils.py) |
| Windows 本机 DHCP 服务器单 Socket 易漏收定向广播或污染 Wi-Fi | 采用双 Socket：`recv_sock` 绑定 `0.0.0.0:67`，`send_sock` 绑定 `(server_ip, 67)`，并用 `select.select` 同时监听两者 | [`dhcp_server.py`](dhcp_server.py) |
| 现场电脑未安装 Wireshark / Npcap 无法定位未知静态 IP 设备 | 静默调用系统内置 `pktmon` 过滤 ARP / UDP 67-68 / 3671，转换文本后自动适配 UTF-16LE/UTF-8 并剔除 Wi-Fi `BSSID:` 与空 MAC 丢弃帧 | [`knx_discovery.py`](knx_discovery.py) |
| 开启 Clash / Meta TUN 代理时，未连通的内网段也会返回 1ms 假 Ping 通 | `_parse_ping_reply` 严格校验回复源 IP 与 `TTL=`，同时结合 KNXnet/IP `UDP 3671` 隧道握手实现三态判定 | [`net_utils.py`](net_utils.py), [`app.py`](app.py) |

---

## 常见问题排查 (FAQ)

1. **提示“启动 pktmon 失败”或“绑定 UDP 67 端口失败”？**
   - 请确认以**管理员身份**运行程序（打包版 EXE 会自动弹出 UAC 提权）。
   - 若提示 UDP 67 端口被占用，请检查本机是否开启了 Windows 移动热点（ICS 服务 `SharedAccess`）或其他 DHCP 软件（如 Tftpd64）。
2. **启动 DHCP 服务后网关一直拿不到 IP？**
   - 请先点击顶部 **「放行防火墙」**，确保入站 UDP 67/68 未被 Windows Defender 防火墙拦截。
   - 确认所选有线网卡已插上网线且静态 IP 与 DHCP 服务监听 IP 一致，然后对网关断电重启触发 `DHCPDISCOVER`。
3. **巡检结果大面积显示橙色「仅Ping通 / 疑似代理劫持」？**
   - 说明本机开启了代理软件的 TUN / 虚拟网卡模式，ICMP 被本地虚拟网卡代答。请关闭代理软件 TUN 模式后重新巡检，或勾选「绑定当前网卡源IP发包」。
4. **导入 `.knxproj` 时提示“设置了 ETS 密码保护”？**
   - 软件会自动弹出密码输入框，输入 ETS 项目密码即可解密加载（支持 ETS5 ZipCrypto 与 ETS6 PBKDF2-AES）。

---

## 后续演进方向

- **KNX IP Secure (`.knxkeys`) 完整支持**：针对现场启用了 KNX IP Secure 加密隧道/路由的网关，支持导入 `.knxkeys` 密钥环文件进行加密通信。
- **场景与回路状态快照对比**：支持保存与导出各楼层实时开关/亮度状态快照用于验收留档。
