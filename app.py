# -*- coding: utf-8 -*-
"""
华康洁净 · KNX IP 网关调试助手 v2.2
made by 智慧信息化事业部
"""

import ctypes
import os
import threading
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from tkinter import filedialog, messagebox, scrolledtext, simpledialog, ttk
from typing import Dict, List, Optional

import openpyxl
from openpyxl.styles import Alignment, Font, PatternFill

from dhcp_server import KnxDhcpServer
from knx_discovery import (
    knx_multicast_search,
    knx_tunnel_test,
    pktmon_capture_devices,
    suggest_same_subnet_ip,
)
from knx_control_panel import KnxControlPanel
from knx_project_parser import (
    KnxProjectPasswordError,
    export_knxproj_to_excel,
    load_gateways_from_excel,
    parse_knxproj,
)
from net_utils import (
    add_secondary_ip,
    allow_knx_firewall,
    clear_knx_firewall,
    delete_ip,
    get_resource_path,
    is_admin,
    list_adapters,
    ping_host,
    ping_host_latency,
    prefix_to_mask,
    restore_adapter_backup,
    save_adapter_backup,
    set_adapter_enabled,
    set_dhcp,
    set_static_ip,
)

APP_VERSION = 'v2.2'
APP_TITLE = f'华康洁净 · KNX IP 网关调试助手 {APP_VERSION}'

# === 品牌视觉色板（源自华康洁净 3.png 蓝绿清新洁净体系 · 轻盈协调） ===
C_SIDEBAR = '#F3F7FB'
C_SIDEBAR_HOVER = '#E7F0F9'
C_SIDEBAR_ACTIVE = '#DFEEF9'
C_SIDEBAR_DIV = '#DCE7F2'
C_BRAND_BLUE = '#0068B7'
C_BRAND_BLUE_HOVER = '#005396'
C_BRAND_GREEN = '#3B9C3E'
C_BG = '#F7FAFC'
C_SURFACE = '#FFFFFF'
C_BORDER = '#DCE7F2'
C_TEXT = '#1E293B'
C_TEXT_SUB = '#475569'
C_TEXT_MUTED = '#64748B'
C_OK = '#1F7A4C'
C_OK_BG = '#ECFDF3'
C_WARN = '#A16207'
C_WARN_BG = '#FEF7E6'
C_ERR = '#DC2626'
C_ERR_BG = '#FEF2F2'
C_TERM_BG = '#F8FAFC'
C_TERM_HDR = '#EEF4FA'
C_TERM_FG = '#334155'

HELP_DOC_TEXT = f"""{APP_TITLE} — 现场使用说明
made by 智慧信息化事业部
====================================================================

本工具专为智能照明 KNX 系统现场调试与巡检设计，单文件绿色运行，无需安装
Python、Wireshark 或 Npcap。双击启动自动请求管理员权限。

--------------------------------------------------------------------
一、 顶部网卡栏（进弱电井前必看）
--------------------------------------------------------------------
1. 目标网卡：自动优先选中「以太网」有线网卡，所有配置均按数字接口索引
   执行，彻底避免中文网卡名乱码问题。
2. 放行防火墙：一键放行入站 UDP 67/68 (DHCP) 与 UDP 3671 (KNX)，启动
   本机 DHCP 服务或抓包测试前建议先点一次；调试完可点「清理防火墙」。
3. 禁用Wi-Fi：进弱电井用 ETS 通过 IP 路由 (224.0.23.12) 下载网关时，
   建议先禁用 Wi-Fi 并关闭代理软件（若顶部出现「代理TUN已开启」提示，
   务必关闭 Clash/Meta TUN 模式，否则会导致未连通网段出现假 Ping 通）。

--------------------------------------------------------------------
二、 网卡与多 IP 配置
--------------------------------------------------------------------
1. 备份与恢复：改 IP 前先点「备份当前配置」（保存为 nic_backup.json），
   调试结束后点「恢复原配置」即可一键还原。
2. 单网卡多 IP：可同时给有线网卡挂多个网段 IP（例如同时挂 192.168.10.200
   与 172.17.1.200）。刷写网关新 IP 后无需改电脑 IP 即可直接 Ping 验证。

--------------------------------------------------------------------
三、 抓包识别 & KNX 发现
--------------------------------------------------------------------
1. KNX 组播搜索：向 224.0.23.12:3671 发搜索包，1 秒列出同网段或直连
   网关的名称、物理地址、IP、MAC、序列号，并可一键测 3671 隧道握手。
2. 网卡抓包识别未知静态 IP：内置调用 Windows pktmon，网线直连未知 IP
   网关后点「开始抓包识别」等待 5 秒，自动揪出设备 MAC、真实 IP 及正在
   寻找的默认网关，选中后点「一键追加同网段 IP 并 Ping」即可立刻连通。

--------------------------------------------------------------------
四、 本机 DHCP 服务器
--------------------------------------------------------------------
当网关出厂默认 DHCP 且现场路由器未开 DHCP 时：
1. 先点顶部「放行防火墙」，再点「按当前网卡自动填充」→「启动 DHCP 服务」。
2. 网线直连网关并将网关断电重启，几秒内租约表即可看到网关 MAC 与临时 IP。

--------------------------------------------------------------------
五、 工程导表 & 网关批量巡检
--------------------------------------------------------------------
1. 通用解析任意未加密 ETS5/ETS6 .knxproj 文件，一键导出 4 Sheet 规范点表
   Excel（项目概览 / KNX_IP网关配置 / 群组地址表 / 拓扑设备清单）。
2. 全楼层并发批量巡检：支持从 .knxproj、Excel 或手动输入加载网关清单；
   同时检测「ICMP Ping 延迟」与「KNX 隧道(3671)」，严格区分：
   - 绿色【在线】：Ping 通且 3671 隧道握手正常
   - 橙色【仅Ping通/疑似劫持】：Ping 通但 3671 不通（常见于代理 TUN 劫持或非 KNX 设备），不计入在线数！
   - 红色【离线】：Ping 与 3671 均超时

--------------------------------------------------------------------
六、 远程控制 & 总线监听（导入任意 .knxproj 自动适配）
--------------------------------------------------------------------
1. 导入任意 ETS5/ETS6 .knxproj（含加密工程密码弹窗解密）后，自动生成
   左侧楼层/区域群组树与右侧自适应控制卡片（与工程导表页共享项目）：
   - DPT 1.001：开关按钮 + 亮灭状态灯（按执行器通道与标志位自动配对反馈）
   - DPT 5.001：0%~100% 调光滑块（松手发送，防拖动洪泛）
   - DPT 17.001/18.001：场景一键触发（自动处理 0~63 报文偏移）
   - DPT 1.008/1.009：窗帘升降/开合；DPT 9.xxx：传感器只读实时回显
2. 多网关路由：支持「自动按支线路由」「指定单一网关」「组播 Routing」
   三种模式，每台网关仅占用 1 条长连接隧道并定时心跳保活。
3. 工程保护：默认开启「安全模式（仅监听/读取）」，防止现场巡检误触；
   内置 9600bps 总线发送队列限流（默认 80ms/帧，可调）。
4. 实时总线监听台：自动反查点位名与 DPT 解码，支持底部手动发报调试。

--------------------------------------------------------------------
七、 ETS6 给 IP 路由器改固定 IP 标准顺序（避坑备忘）
--------------------------------------------------------------------
1. 关闭 Wi-Fi 与代理软件，仅留有线网卡直连。
2. 在 ETS 总线接口中选本机有线网卡「IP 路由 (224.0.23.12)」（或用 KNX/USB）。
3. 先右键路由器 →「下载 → 下载物理地址」（按面板编程键确认红灯常亮，待
   红灯自动熄灭、地址从 15.15.0 变为目标地址如 1.1.0）。
4. 再右键 →「下载 → 下载应用程序」刷入目标静态 IP。
"""


def enable_dpi_awareness():
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


class NavButton(tk.Frame):
    """轻盈协调的侧边栏导航项（浅蓝底 + 品牌蓝激活态）"""
    def __init__(self, parent, text, command, **kwargs):
        super().__init__(parent, bg=C_SIDEBAR, cursor='hand2', **kwargs)
        self._command = command
        self._active = False

        self.indicator = tk.Frame(self, width=4, bg=C_SIDEBAR)
        self.indicator.pack(side='left', fill='y')

        self.label = tk.Label(
            self, text=text, bg=C_SIDEBAR, fg='#334E68',
            font=('Microsoft YaHei UI', 10), anchor='w', padx=16, pady=11,
        )
        self.label.pack(side='left', fill='both', expand=True)

        for w in (self, self.label, self.indicator):
            w.bind('<Button-1>', lambda _e: self._command())
            w.bind('<Enter>', self._on_enter)
            w.bind('<Leave>', self._on_leave)

    def set_active(self, active: bool):
        self._active = active
        if active:
            self.configure(bg=C_SIDEBAR_ACTIVE)
            self.indicator.configure(bg=C_BRAND_BLUE)
            self.label.configure(bg=C_SIDEBAR_ACTIVE, fg=C_BRAND_BLUE, font=('Microsoft YaHei UI', 10, 'bold'))
        else:
            self.configure(bg=C_SIDEBAR)
            self.indicator.configure(bg=C_SIDEBAR)
            self.label.configure(bg=C_SIDEBAR, fg='#334E68', font=('Microsoft YaHei UI', 10))

    def _on_enter(self, _e):
        if not self._active:
            self.configure(bg=C_SIDEBAR_HOVER)
            self.indicator.configure(bg=C_SIDEBAR_HOVER)
            self.label.configure(bg=C_SIDEBAR_HOVER, fg=C_BRAND_BLUE)

    def _on_leave(self, _e):
        if not self._active:
            self.configure(bg=C_SIDEBAR)
            self.indicator.configure(bg=C_SIDEBAR)
            self.label.configure(bg=C_SIDEBAR, fg='#334E68')


class KnxDebugApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title(APP_TITLE)
        self.root.geometry('1220x800')
        self.root.minsize(1040, 700)
        self.root.configure(bg=C_BG)

        # 设置窗口图标
        ico_path = get_resource_path(os.path.join('assets', 'app_icon.ico'))
        if os.path.exists(ico_path):
            try:
                self.root.iconbitmap(ico_path)
            except Exception:
                pass

        self.adapters: List[Dict] = []
        self.current_adapter: Optional[Dict] = None
        self.dhcp_server: Optional[KnxDhcpServer] = None
        self.parsed_project: Optional[Dict] = None
        self.inspect_gateways: List[Dict] = []
        self._logo_img = None
        self.nav_buttons: Dict[str, NavButton] = {}
        self.pages: Dict[str, tk.Frame] = {}

        self._setup_style()
        self._build_layout()
        self.root.protocol('WM_DELETE_WINDOW', self._on_close)

        self.switch_page('ip')
        self.log(f'{APP_TITLE} 已就绪。' + (
            '当前为【管理员权限】，全部功能可用。' if is_admin()
            else '警告：非管理员权限！修改 IP、放行防火墙和抓包需要管理员权限。'
        ))
        self.refresh_adapters()

    def _setup_style(self):
        style = ttk.Style()
        style.theme_use('clam')

        style.configure('.', font=('Microsoft YaHei UI', 9), background=C_SURFACE, foreground=C_TEXT)
        style.configure('TFrame', background=C_SURFACE)
        style.configure('Canvas.TFrame', background=C_BG)
        style.configure('TLabel', background=C_SURFACE, foreground=C_TEXT)
        style.configure('Sub.TLabel', background=C_SURFACE, foreground=C_TEXT_SUB)
        style.configure('Section.TLabel', background=C_SURFACE, foreground=C_TEXT, font=('Microsoft YaHei UI', 10, 'bold'))
        style.configure('TCheckbutton', background=C_SURFACE, foreground=C_TEXT)
        style.map('TCheckbutton', background=[('active', C_SURFACE)])

        # Entry & Combobox
        style.configure('TEntry', fieldbackground='#FFFFFF', bordercolor='#CBD5E1', lightcolor='#CBD5E1', darkcolor='#CBD5E1', padding=(6, 4))
        style.map('TEntry', bordercolor=[('focus', C_BRAND_BLUE)])
        style.configure('TCombobox', fieldbackground='#FFFFFF', bordercolor='#CBD5E1', padding=(6, 4))

        # Primary button
        style.configure('Primary.TButton', background=C_BRAND_BLUE, foreground='#FFFFFF', borderwidth=0, padding=(12, 6), font=('Microsoft YaHei UI', 9, 'bold'))
        style.map('Primary.TButton', background=[('active', C_BRAND_BLUE_HOVER), ('disabled', '#94A3B8')], foreground=[('disabled', '#F1F5F9')])

        # Secondary button
        style.configure('Secondary.TButton', background='#FFFFFF', foreground=C_TEXT, bordercolor='#CBD5E1', borderwidth=1, padding=(10, 5))
        style.map('Secondary.TButton', background=[('active', '#F1F5F9'), ('disabled', '#F8FAFC')], foreground=[('disabled', '#94A3B8')])

        # Subtle danger button
        style.configure('Danger.TButton', background='#FEF2F2', foreground=C_ERR, bordercolor='#FECACA', borderwidth=1, padding=(10, 5))
        style.map('Danger.TButton', background=[('active', '#FEE2E2')])

        # Treeview
        style.configure(
            'Modern.Treeview',
            background='#FFFFFF', fieldbackground='#FFFFFF', foreground=C_TEXT,
            rowheight=28, borderwidth=0, font=('Microsoft YaHei UI', 9),
        )
        style.configure(
            'Modern.Treeview.Heading',
            background='#F8FAFC', foreground='#334155', relief='flat',
            font=('Microsoft YaHei UI', 9, 'bold'), padding=(6, 6),
        )
        style.map('Modern.Treeview', background=[('selected', '#E0F2FE')], foreground=[('selected', '#0369A1')])
        style.map('Modern.Treeview.Heading', background=[('active', '#EEF2F6')])

    def _make_panel(self, parent, title: str, subtitle: str = '', expand: bool = False):
        """创建现代扁平白色面板（1px 细边框，无嵌套卡片）"""
        outer = tk.Frame(parent, bg=C_SURFACE, highlightbackground=C_BORDER, highlightthickness=1)
        outer.pack(fill='both' if expand else 'x', expand=expand, pady=(0, 12))

        header = tk.Frame(outer, bg=C_SURFACE, padx=14, pady=10)
        header.pack(fill='x')
        tk.Label(header, text=title, bg=C_SURFACE, fg=C_TEXT, font=('Microsoft YaHei UI', 10, 'bold')).pack(side='left')
        if subtitle:
            tk.Label(header, text=f'  {subtitle}', bg=C_SURFACE, fg=C_TEXT_MUTED, font=('Microsoft YaHei UI', 8)).pack(side='left', pady=(2, 0))

        tk.Frame(outer, height=1, bg='#EEF2F6').pack(fill='x')
        body = tk.Frame(outer, bg=C_SURFACE, padx=14, pady=12)
        body.pack(fill='both', expand=expand)
        return body

    def _build_layout(self):
        # ================= 左侧轻盈浅蓝品牌导航栏 =================
        sidebar = tk.Frame(self.root, width=228, bg=C_SIDEBAR)
        sidebar.pack(side='left', fill='y')
        sidebar.pack_propagate(False)
        tk.Frame(self.root, width=1, bg=C_BORDER).pack(side='left', fill='y')

        # 品牌 Logo 区（彩色 3.png 匹配浅色侧边栏）
        brand_box = tk.Frame(sidebar, bg=C_SIDEBAR, padx=18, pady=18)
        brand_box.pack(fill='x')

        logo_path = get_resource_path(os.path.join('assets', 'logo_color.png'))
        if os.path.exists(logo_path):
            try:
                self._logo_img = tk.PhotoImage(file=logo_path)
                tk.Label(brand_box, image=self._logo_img, bg=C_SIDEBAR, anchor='w').pack(anchor='w')
            except Exception:
                tk.Label(brand_box, text='华康洁净', bg=C_SIDEBAR, fg=C_BRAND_BLUE, font=('Microsoft YaHei UI', 14, 'bold')).pack(anchor='w')
        else:
            tk.Label(brand_box, text='华康洁净', bg=C_SIDEBAR, fg=C_BRAND_BLUE, font=('Microsoft YaHei UI', 14, 'bold')).pack(anchor='w')

        title_row = tk.Frame(brand_box, bg=C_SIDEBAR)
        title_row.pack(fill='x', pady=(10, 0))
        tk.Label(title_row, text='KNX IP 调试助手', bg=C_SIDEBAR, fg=C_TEXT, font=('Microsoft YaHei UI', 10, 'bold')).pack(side='left')
        tk.Label(title_row, text=APP_VERSION, bg='#E0EFFA', fg=C_BRAND_BLUE, font=('Consolas', 8, 'bold'), padx=6, pady=1).pack(side='right')

        tk.Frame(sidebar, height=1, bg=C_SIDEBAR_DIV).pack(fill='x', padx=14, pady=(0, 10))

        # 导航菜单
        nav_items = [
            ('ip', '网卡与多 IP 配置'),
            ('scan', '抓包识别 & KNX 发现'),
            ('dhcp', '本机 DHCP 服务器'),
            ('proj', '工程导表 & 批量巡检'),
            ('ctrl', '远程控制 & 总线监听'),
        ]
        for key, label in nav_items:
            btn = NavButton(sidebar, label, command=lambda k=key: self.switch_page(k))
            btn.pack(fill='x', pady=2)
            self.nav_buttons[key] = btn

        # 底部状态 + 使用说明 + 署名
        bottom_box = tk.Frame(sidebar, bg=C_SIDEBAR, padx=14, pady=14)
        bottom_box.pack(side='bottom', fill='x')

        # 权限标识（柔和品牌绿/暖琥珀）
        adm_bg = C_OK_BG if is_admin() else C_WARN_BG
        adm_fg = C_OK if is_admin() else C_WARN
        adm_txt = '● 管理员权限已就绪' if is_admin() else '● 非管理员 (部分受限)'
        tk.Label(bottom_box, text=adm_txt, bg=adm_bg, fg=adm_fg, font=('Microsoft YaHei UI', 8, 'bold'), pady=5).pack(fill='x', pady=(0, 8))

        # 使用说明按钮
        help_btn = tk.Button(
            bottom_box, text='查看使用说明', command=self._show_help_dialog,
            bg='#FFFFFF', fg=C_BRAND_BLUE, activebackground='#E7F0F9', activeforeground=C_BRAND_BLUE_HOVER,
            relief='flat', highlightbackground=C_BORDER, highlightthickness=1,
            bd=0, pady=6, font=('Microsoft YaHei UI', 9, 'bold'), cursor='hand2',
        )
        help_btn.pack(fill='x', pady=(0, 12))

        tk.Frame(bottom_box, height=1, bg=C_SIDEBAR_DIV).pack(fill='x', pady=(0, 10))
        tk.Label(
            bottom_box, text='made by 智慧信息化事业部',
            bg=C_SIDEBAR, fg=C_TEXT_MUTED, font=('Microsoft YaHei UI', 8),
        ).pack(anchor='center')

        # ================= 右侧主操作区 =================
        right_col = tk.Frame(self.root, bg=C_BG)
        right_col.pack(side='right', fill='both', expand=True)

        # 顶部全局网卡上下文栏
        topbar = tk.Frame(right_col, bg=C_SURFACE, highlightbackground=C_BORDER, highlightthickness=1)
        topbar.pack(fill='x')

        top_r1 = tk.Frame(topbar, bg=C_SURFACE, padx=16, pady=10)
        top_r1.pack(fill='x')

        tk.Label(top_r1, text='目标网卡', bg=C_SURFACE, fg=C_TEXT, font=('Microsoft YaHei UI', 9, 'bold')).pack(side='left', padx=(0, 8))
        self.adapter_var = tk.StringVar()
        self.adapter_combo = ttk.Combobox(top_r1, textvariable=self.adapter_var, state='readonly', width=44)
        self.adapter_combo.pack(side='left', padx=(0, 8))
        self.adapter_combo.bind('<<ComboboxSelected>>', self._on_adapter_selected)

        ttk.Button(top_r1, text='刷新', style='Secondary.TButton', width=6, command=self.refresh_adapters).pack(side='left', padx=2)
        ttk.Button(top_r1, text='放行防火墙', style='Secondary.TButton', command=self._on_allow_fw).pack(side='left', padx=2)
        ttk.Button(top_r1, text='清理防火墙', style='Secondary.TButton', command=self._on_clear_fw).pack(side='left', padx=2)
        self.wifi_btn = ttk.Button(top_r1, text='禁用Wi-Fi', style='Secondary.TButton', command=self._on_toggle_wifi)
        self.wifi_btn.pack(side='left', padx=2)

        # 代理 TUN 警告徽章（检测到 Meta/Clash 时动态显示）
        self.proxy_warn_lbl = tk.Label(
            top_r1, text='', bg=C_WARN_BG, fg=C_WARN,
            font=('Microsoft YaHei UI', 8, 'bold'), padx=8, pady=3,
        )

        # 第二行：网卡详情摘要
        top_r2 = tk.Frame(topbar, bg='#F8FAFC', padx=16, pady=5)
        top_r2.pack(fill='x')
        self.nic_info_var = tk.StringVar(value='正在读取网卡信息...')
        tk.Label(top_r2, textvariable=self.nic_info_var, bg='#F8FAFC', fg=C_TEXT_SUB, font=('Consolas', 8)).pack(side='left')

        # 页面容器
        self.page_container = tk.Frame(right_col, bg=C_BG, padx=16, pady=12)
        self.page_container.pack(fill='both', expand=True)

        for key in ('ip', 'scan', 'dhcp', 'proj', 'ctrl'):
            f = tk.Frame(self.page_container, bg=C_BG)
            self.pages[key] = f

        self._build_page_ip(self.pages['ip'])
        self._build_page_scan(self.pages['scan'])
        self._build_page_dhcp(self.pages['dhcp'])
        self._build_page_proj(self.pages['proj'])
        self._build_page_ctrl(self.pages['ctrl'])

        # 底部轻盈浅色运行日志区
        tk.Frame(right_col, height=1, bg=C_BORDER).pack(fill='x', side='bottom')
        term_wrap = tk.Frame(right_col, bg=C_TERM_BG)
        term_wrap.pack(fill='x', side='bottom')

        term_bar = tk.Frame(term_wrap, bg=C_TERM_HDR, padx=14, pady=4)
        term_bar.pack(fill='x')
        tk.Label(term_bar, text='运行日志', bg=C_TERM_HDR, fg=C_TEXT_SUB, font=('Microsoft YaHei UI', 8, 'bold')).pack(side='left')
        tk.Button(
            term_bar, text='清空', command=self._clear_log,
            bg='#FFFFFF', fg=C_TEXT_SUB, activebackground='#E2ECF5', activeforeground=C_TEXT,
            relief='flat', highlightbackground='#CBD8E6', highlightthickness=1,
            bd=0, padx=10, pady=1, font=('Microsoft YaHei UI', 8), cursor='hand2',
        ).pack(side='right')

        self.log_text = scrolledtext.ScrolledText(
            term_wrap, height=6, bg=C_TERM_BG, fg=C_TERM_FG, insertbackground=C_TEXT,
            font=('Consolas', 9), relief='flat', bd=0, padx=12, pady=6, state='disabled', wrap='word',
        )
        self.log_text.pack(fill='x')

    def switch_page(self, key: str):
        for k, frame in self.pages.items():
            if k == key:
                frame.pack(fill='both', expand=True)
            else:
                frame.pack_forget()
        for k, btn in self.nav_buttons.items():
            btn.set_active(k == key)

    def _show_help_dialog(self):
        win = tk.Toplevel(self.root)
        win.title('华康洁净 · KNX IP 网关调试助手 — 使用说明')
        win.geometry('780x640')
        win.configure(bg=C_BG)
        win.transient(self.root)

        hdr = tk.Frame(win, bg=C_SIDEBAR, padx=18, pady=12)
        hdr.pack(fill='x')
        tk.Label(hdr, text='KNX IP 网关调试助手 · 使用说明', bg=C_SIDEBAR, fg=C_BRAND_BLUE, font=('Microsoft YaHei UI', 11, 'bold')).pack(side='left')
        tk.Label(hdr, text='made by 智慧信息化事业部', bg=C_SIDEBAR, fg=C_TEXT_MUTED, font=('Microsoft YaHei UI', 8)).pack(side='right')
        tk.Frame(win, height=1, bg=C_BORDER).pack(fill='x')

        body = tk.Frame(win, bg=C_BG, padx=14, pady=12)
        body.pack(fill='both', expand=True)

        txt = scrolledtext.ScrolledText(
            body, font=('Microsoft YaHei UI', 9), bg='#FFFFFF', fg=C_TEXT,
            relief='flat', highlightbackground=C_BORDER, highlightthickness=1,
            wrap='word', padx=14, pady=12,
        )
        txt.insert('1.0', HELP_DOC_TEXT.strip())
        txt.configure(state='disabled')
        txt.pack(fill='both', expand=True)

        ttk.Button(body, text='关闭说明', style='Primary.TButton', width=14, command=win.destroy).pack(pady=(10, 0))

    # ================= Page 1: 网卡与多 IP =================
    def _build_page_ip(self, parent):
        # 面板 1：当前 IP 列表 + 备份恢复
        b1 = self._make_panel(parent, '当前网卡 IPv4 地址列表', '支持单网卡同时挂载多个网段 IP')
        cols = ('ip', 'mask', 'prefix')
        self.ip_tree = ttk.Treeview(b1, columns=cols, show='headings', height=4, style='Modern.Treeview')
        self.ip_tree.heading('ip', text='IPv4 地址')
        self.ip_tree.heading('mask', text='子网掩码')
        self.ip_tree.heading('prefix', text='前缀')
        self.ip_tree.column('ip', width=220, anchor='center')
        self.ip_tree.column('mask', width=220, anchor='center')
        self.ip_tree.column('prefix', width=90, anchor='center')
        self.ip_tree.pack(side='left', fill='x', expand=True)

        act_col = tk.Frame(b1, bg=C_SURFACE, padx=12)
        act_col.pack(side='right', fill='y')
        ttk.Button(act_col, text='备份当前配置', style='Primary.TButton', width=15, command=self._on_backup_nic).pack(pady=2)
        ttk.Button(act_col, text='恢复原配置', style='Secondary.TButton', width=15, command=self._on_restore_nic).pack(pady=2)
        ttk.Button(act_col, text='切回 DHCP', style='Secondary.TButton', width=15, command=self._on_set_dhcp).pack(pady=2)
        ttk.Button(act_col, text='删除选中 IP', style='Danger.TButton', width=15, command=self._on_delete_ip).pack(pady=2)

        # 中部两列（主静态 IP | 追加多 IP）
        mid = tk.Frame(parent, bg=C_BG)
        mid.pack(fill='x', pady=(0, 12))

        left_wrap = tk.Frame(mid, bg=C_SURFACE, highlightbackground=C_BORDER, highlightthickness=1)
        left_wrap.pack(side='left', fill='both', expand=True, padx=(0, 6))
        tk.Label(left_wrap, text='设置主静态 IP（替换现有 IP）', bg=C_SURFACE, fg=C_TEXT, font=('Microsoft YaHei UI', 9, 'bold'), padx=14, pady=9).pack(anchor='w')
        tk.Frame(left_wrap, height=1, bg='#EEF2F6').pack(fill='x')
        lf_body = tk.Frame(left_wrap, bg=C_SURFACE, padx=14, pady=10)
        lf_body.pack(fill='both', expand=True)

        self.main_ip_var = tk.StringVar(value='172.17.1.200')
        self.main_mask_var = tk.StringVar(value='255.255.255.0')
        self.main_gw_var = tk.StringVar(value='')
        for r, (lbl, var) in enumerate([('静态 IP 地址', self.main_ip_var), ('子网掩码', self.main_mask_var), ('默认网关 (可留空)', self.main_gw_var)]):
            tk.Label(lf_body, text=lbl, bg=C_SURFACE, fg=C_TEXT_SUB, font=('Microsoft YaHei UI', 9)).grid(row=r, column=0, sticky='e', padx=(0, 10), pady=5)
            ttk.Entry(lf_body, textvariable=var, width=24).grid(row=r, column=1, sticky='w', pady=5)
        ttk.Button(lf_body, text='应用主静态 IP', style='Primary.TButton', command=self._on_set_main_ip).grid(row=3, column=0, columnspan=2, sticky='ew', pady=(10, 0))

        right_wrap = tk.Frame(mid, bg=C_SURFACE, highlightbackground=C_BORDER, highlightthickness=1)
        right_wrap.pack(side='right', fill='both', expand=True, padx=(6, 0))
        tk.Label(right_wrap, text='追加辅助 IP（单网卡挂多网段）', bg=C_SURFACE, fg=C_TEXT, font=('Microsoft YaHei UI', 9, 'bold'), padx=14, pady=9).pack(anchor='w')
        tk.Frame(right_wrap, height=1, bg='#EEF2F6').pack(fill='x')
        rf_body = tk.Frame(right_wrap, bg=C_SURFACE, padx=14, pady=10)
        rf_body.pack(fill='both', expand=True)

        self.sec_ip_var = tk.StringVar(value='192.168.10.200')
        self.sec_mask_var = tk.StringVar(value='255.255.255.0')
        tk.Label(rf_body, text='新增 IP 地址', bg=C_SURFACE, fg=C_TEXT_SUB, font=('Microsoft YaHei UI', 9)).grid(row=0, column=0, sticky='e', padx=(0, 10), pady=5)
        ttk.Entry(rf_body, textvariable=self.sec_ip_var, width=24).grid(row=0, column=1, sticky='w', pady=5)
        tk.Label(rf_body, text='子网掩码', bg=C_SURFACE, fg=C_TEXT_SUB, font=('Microsoft YaHei UI', 9)).grid(row=1, column=0, sticky='e', padx=(0, 10), pady=5)
        ttk.Entry(rf_body, textvariable=self.sec_mask_var, width=24).grid(row=1, column=1, sticky='w', pady=5)
        ttk.Button(rf_body, text='添加该辅助 IP', style='Primary.TButton', command=self._on_add_sec_ip).grid(row=2, column=0, columnspan=2, sticky='ew', pady=(8, 8))

        q_row = tk.Frame(rf_body, bg=C_SURFACE)
        q_row.grid(row=3, column=0, columnspan=2, sticky='w')
        tk.Label(q_row, text='快捷追加:', bg=C_SURFACE, fg=C_TEXT_MUTED, font=('Microsoft YaHei UI', 8)).pack(side='left', padx=(0, 6))
        for qip in ('192.168.1.200', '192.168.10.200', '172.17.1.200'):
            ttk.Button(q_row, text=qip, style='Secondary.TButton', width=13, command=lambda x=qip: self._quick_add_ip(x)).pack(side='left', padx=2)

        # 面板 3：单点连通性测试
        b3 = self._make_panel(parent, '单点连通性测试', '支持 Ping 与 KNXnet/IP 3671 隧道握手验证')
        self.ping_ip_var = tk.StringVar(value='192.168.10.10')
        tk.Label(b3, text='目标网关 IP', bg=C_SURFACE, fg=C_TEXT_SUB).pack(side='left', padx=(0, 8))
        ttk.Entry(b3, textvariable=self.ping_ip_var, width=22).pack(side='left', padx=(0, 10))
        ttk.Button(b3, text='Ping 测试', style='Primary.TButton', width=12, command=lambda: self._run_ping(self.ping_ip_var.get())).pack(side='left', padx=4)
        ttk.Button(b3, text='KNX 隧道握手测试 (3671)', style='Secondary.TButton', command=lambda: self._run_tunnel_test(self.ping_ip_var.get())).pack(side='left', padx=4)

    # ================= Page 2: 抓包识别 & KNX 发现 =================
    def _build_page_scan(self, parent):
        b1 = self._make_panel(parent, 'KNXnet/IP 组播发现', '向 224.0.23.12:3671 广播搜索，1 秒识别同网段 KNX IP 网关', expand=True)
        bar1 = tk.Frame(b1, bg=C_SURFACE)
        bar1.pack(fill='x', pady=(0, 8))
        ttk.Button(bar1, text='开始组播搜索', style='Primary.TButton', command=self._on_knx_search).pack(side='left', padx=(0, 6))
        ttk.Button(bar1, text='隧道握手测试(选中)', style='Secondary.TButton', command=self._on_test_selected_knx).pack(side='left', padx=4)
        ttk.Button(bar1, text='Ping 选中设备', style='Secondary.TButton', command=self._on_ping_selected_knx).pack(side='left', padx=4)

        k_cols = ('name', 'knx_addr', 'ip', 'port', 'mac', 'serial')
        self.knx_tree = ttk.Treeview(b1, columns=k_cols, show='headings', height=4, style='Modern.Treeview')
        for cid, txt, w in [('name', '设备名称', 180), ('knx_addr', 'KNX物理地址', 100), ('ip', 'IP地址', 130), ('port', '端口', 70), ('mac', 'MAC地址', 150), ('serial', '序列号', 140)]:
            self.knx_tree.heading(cid, text=txt)
            self.knx_tree.column(cid, width=w, anchor='center')
        self.knx_tree.pack(fill='both', expand=True)

        b2 = self._make_panel(parent, '网卡抓包识别未知固定 IP', '内置 Windows pktmon，无需 Wireshark / Npcap', expand=True)
        bar2 = tk.Frame(b2, bg=C_SURFACE)
        bar2.pack(fill='x', pady=(0, 8))
        tk.Label(bar2, text='抓包时长(秒):', bg=C_SURFACE, fg=C_TEXT_SUB).pack(side='left', padx=(0, 6))
        self.cap_sec_var = tk.StringVar(value='5')
        ttk.Spinbox(bar2, from_=3, to=20, textvariable=self.cap_sec_var, width=5).pack(side='left', padx=(0, 10))
        self.cap_btn = ttk.Button(bar2, text='开始抓包识别默认 IP', style='Primary.TButton', command=self._on_pktmon_capture)
        self.cap_btn.pack(side='left', padx=4)
        ttk.Button(bar2, text='一键追加同网段 IP 并 Ping', style='Secondary.TButton', command=self._on_apply_same_subnet).pack(side='left', padx=6)

        c_cols = ('mac', 'ip', 'gw', 'proto', 'count')
        self.cap_tree = ttk.Treeview(b2, columns=c_cols, show='headings', height=5, style='Modern.Treeview')
        for cid, txt, w in [('mac', '设备 MAC 地址', 160), ('ip', '识别到的设备 IP', 140), ('gw', '正在寻找的默认网关', 140), ('proto', '报文特征说明', 240), ('count', '包数', 70)]:
            self.cap_tree.heading(cid, text=txt)
            self.cap_tree.column(cid, width=w, anchor='center')
        self.cap_tree.pack(fill='both', expand=True)

    # ================= Page 3: 本机 DHCP 服务器 =================
    def _build_page_dhcp(self, parent):
        b1 = self._make_panel(parent, '本机 DHCP 服务配置', '用于给默认 DHCP 模式的 KNX IP 网关分配临时 IP')
        grid = tk.Frame(b1, bg=C_SURFACE)
        grid.pack(fill='x')

        self.dhcp_srv_ip_var = tk.StringVar(value='172.17.1.200')
        self.dhcp_start_var = tk.StringVar(value='172.17.1.210')
        self.dhcp_end_var = tk.StringVar(value='172.17.1.220')
        self.dhcp_mask_var = tk.StringVar(value='255.255.255.0')
        self.dhcp_gw_var = tk.StringVar(value='172.17.1.254')

        for lbl, var, r, c in [
            ('监听网卡 IP', self.dhcp_srv_ip_var, 0, 0),
            ('地址池起始 IP', self.dhcp_start_var, 0, 2),
            ('地址池结束 IP', self.dhcp_end_var, 0, 4),
            ('子网掩码', self.dhcp_mask_var, 1, 0),
            ('下发默认网关', self.dhcp_gw_var, 1, 2),
        ]:
            tk.Label(grid, text=lbl, bg=C_SURFACE, fg=C_TEXT_SUB).grid(row=r, column=c, sticky='e', padx=(8, 6), pady=6)
            ttk.Entry(grid, textvariable=var, width=18).grid(row=r, column=c + 1, sticky='w', padx=(0, 12), pady=6)

        bar = tk.Frame(b1, bg=C_SURFACE)
        bar.pack(fill='x', pady=(10, 0))
        self.dhcp_start_btn = ttk.Button(bar, text='启动 DHCP 服务', style='Primary.TButton', width=16, command=self._on_start_dhcp)
        self.dhcp_start_btn.pack(side='left', padx=(0, 8))
        self.dhcp_stop_btn = ttk.Button(bar, text='停止 DHCP 服务', style='Danger.TButton', width=14, state='disabled', command=self._on_stop_dhcp)
        self.dhcp_stop_btn.pack(side='left', padx=(0, 8))
        ttk.Button(bar, text='按当前网卡自动填充', style='Secondary.TButton', command=self._autofill_dhcp_from_nic).pack(side='left', padx=4)

        self.dhcp_status_lbl = tk.Label(bar, text='● 未启动', bg=C_WARN_BG, fg=C_WARN, font=('Microsoft YaHei UI', 8, 'bold'), padx=10, pady=4)
        self.dhcp_status_lbl.pack(side='right')

        b2 = self._make_panel(parent, '已分配 DHCP 租约列表', '插上网线或将网关断电重启后自动出现', expand=True)
        l_cols = ('mac', 'ip', 'hostname', 'state', 'time')
        self.lease_tree = ttk.Treeview(b2, columns=l_cols, show='headings', height=8, style='Modern.Treeview')
        for cid, txt, w in [('mac', '网关 MAC 地址', 170), ('ip', '已分配临时 IP', 150), ('hostname', '主机名', 160), ('state', '状态', 140), ('time', '分配时间', 120)]:
            self.lease_tree.heading(cid, text=txt)
            self.lease_tree.column(cid, width=w, anchor='center')
        self.lease_tree.pack(fill='both', expand=True)

        l_bar = tk.Frame(b2, bg=C_SURFACE)
        l_bar.pack(fill='x', pady=(8, 0))
        ttk.Button(l_bar, text='Ping 选中租约 IP', style='Secondary.TButton', command=self._on_ping_lease).pack(side='left', padx=(0, 6))
        ttk.Button(l_bar, text='KNX 隧道握手测试', style='Secondary.TButton', command=self._on_tunnel_lease).pack(side='left', padx=4)

    # ================= Page 4: 工程导表 & 批量巡检 =================
    def _build_page_proj(self, parent):
        b1 = self._make_panel(parent, 'ETS 工程 (.knxproj) 解析与点表导出', '通用支持未加密 ETS5 / ETS6 项目，一键生成规范 Excel')
        r1 = tk.Frame(b1, bg=C_SURFACE)
        r1.pack(fill='x')
        ttk.Button(r1, text='导入 .knxproj 文件', style='Primary.TButton', command=self._on_import_knxproj).pack(side='left', padx=(0, 6))
        self.export_xlsx_btn = ttk.Button(r1, text='一键导出点表 Excel', style='Secondary.TButton', state='disabled', command=self._on_export_knxproj_excel)
        self.export_xlsx_btn.pack(side='left', padx=4)
        self.goto_ctrl_btn = ttk.Button(r1, text='前往远程控制 →', style='Secondary.TButton', state='disabled', command=lambda: self.switch_page('ctrl'))
        self.goto_ctrl_btn.pack(side='left', padx=4)
        ttk.Button(r1, text='从 Excel 导入网关清单', style='Secondary.TButton', command=self._on_import_gw_excel).pack(side='left', padx=4)
        ttk.Button(r1, text='手动添加 IP', style='Secondary.TButton', command=self._on_manual_add_gw).pack(side='left', padx=4)
        ttk.Button(r1, text='清空列表', style='Danger.TButton', command=self._on_clear_gw_list).pack(side='left', padx=4)

        self.proj_summary_var = tk.StringVar(value='尚未导入 .knxproj 工程（也可直接从 Excel 导入网关清单或手动添加 IP 进行批量巡检）')
        tk.Label(b1, textvariable=self.proj_summary_var, bg=C_SURFACE, fg=C_TEXT_SUB, font=('Microsoft YaHei UI', 8)).pack(anchor='w', pady=(8, 0))

        b2 = self._make_panel(parent, '全楼层 KNX IP 网关并发巡检', '严格校验回复源 IP + KNX 3671 隧道握手，杜绝代理假 Ping 通', expand=True)
        bar = tk.Frame(b2, bg=C_SURFACE)
        bar.pack(fill='x', pady=(0, 8))
        self.inspect_btn = ttk.Button(bar, text='开始批量巡检', style='Primary.TButton', width=14, command=self._on_batch_inspect)
        self.inspect_btn.pack(side='left', padx=(0, 10))
        self.check_tunnel_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(bar, text='检测 KNX 隧道 (3671)', variable=self.check_tunnel_var).pack(side='left', padx=(0, 10))
        self.bind_nic_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(bar, text='绑定当前网卡源IP发包', variable=self.bind_nic_var).pack(side='left', padx=(0, 10))
        ttk.Button(bar, text='导出巡检报告', style='Secondary.TButton', command=self._on_export_inspect_report).pack(side='left', padx=4)

        self.insp_stats_var = tk.StringVar(value='待巡检：0 台')
        tk.Label(bar, textvariable=self.insp_stats_var, bg=C_SURFACE, fg=C_TEXT, font=('Microsoft YaHei UI', 9, 'bold')).pack(side='right')

        cols = ('line', 'phys', 'name', 'ip', 'mac', 'ets_dl', 'ping', 'tunnel')
        self.insp_tree = ttk.Treeview(b2, columns=cols, show='headings', height=10, style='Modern.Treeview')
        for cid, txt, w in [
            ('line', '楼层/支线', 105),
            ('phys', '物理地址', 75),
            ('name', '设备名称', 140),
            ('ip', 'IP地址', 120),
            ('mac', 'MAC地址', 140),
            ('ets_dl', 'ETS状态', 72),
            ('ping', 'Ping 状态/延迟', 135),
            ('tunnel', 'KNX 隧道 (3671)', 165),
        ]:
            self.insp_tree.heading(cid, text=txt)
            self.insp_tree.column(cid, width=w, anchor='center')
        self.insp_tree.tag_configure('online', foreground=C_OK)
        self.insp_tree.tag_configure('warn', foreground=C_WARN)
        self.insp_tree.tag_configure('offline', foreground=C_ERR)

        yscroll = ttk.Scrollbar(b2, orient='vertical', command=self.insp_tree.yview)
        self.insp_tree.configure(yscrollcommand=yscroll.set)
        self.insp_tree.pack(side='left', fill='both', expand=True)
        yscroll.pack(side='right', fill='y')

    # ================= Page 5: KNX 远程控制与总线监听 =================
    def _build_page_ctrl(self, parent):
        self.ctrl_panel = KnxControlPanel(
            parent,
            root=self.root,
            log_cb=self.log,
            local_ip_resolver=self._pick_local_ip_for,
            on_import_request=self._on_import_knxproj,
        )
        self.ctrl_panel.pack(fill='both', expand=True)

    # ================= 通用辅助 =================
    def log(self, msg: str):
        def _append():
            now = datetime.now().strftime('%H:%M:%S')
            line = msg if msg.startswith('[') else f'[{now}] {msg}'
            self.log_text.configure(state='normal')
            self.log_text.insert('end', line + '\n')
            self.log_text.see('end')
            self.log_text.configure(state='disabled')
        self.root.after(0, _append)

    def _clear_log(self):
        self.log_text.configure(state='normal')
        self.log_text.delete('1.0', 'end')
        self.log_text.configure(state='disabled')

    def _run_bg(self, fn):
        threading.Thread(target=fn, daemon=True).start()

    def _has_proxy_tun_up(self) -> Optional[str]:
        for a in self.adapters:
            if a.get('Status') == 'Up':
                nm = (a.get('Name', '') + ' ' + a.get('Desc', '')).lower()
                if any(k in nm for k in ('meta', 'clash', 'mihomo', 'sing-box', 'wintun', 'tun')):
                    return a.get('Name', 'TUN')
        return None

    # ================= 网卡逻辑 =================
    def refresh_adapters(self):
        def _task():
            adapters = list_adapters()
            def _ui():
                self.adapters = adapters
                if not adapters:
                    self.nic_info_var.set('未检测到可用网卡')
                    return
                prev_idx = self.current_adapter['ifIndex'] if self.current_adapter else None
                display_list = []
                sel_pos = 0
                for i, a in enumerate(adapters):
                    ips = ', '.join(x['IP'] for x in a.get('IPs', [])) or '无IP'
                    display_list.append(f"[{a['ifIndex']}] {a['Name']} ({a['Status']}) — {ips}")
                    if prev_idx is not None and a['ifIndex'] == prev_idx:
                        sel_pos = i
                    elif prev_idx is None and ('以太网' in a['Name'] or 'Ethernet' in a['Name']):
                        sel_pos = i
                self.adapter_combo['values'] = display_list
                self.adapter_combo.current(sel_pos)
                self._apply_selected_adapter(sel_pos)
                self._update_wifi_btn()

                tun = self._has_proxy_tun_up()
                if tun:
                    self.proxy_warn_lbl.configure(text=f'⚠ 代理TUN({tun})已开启，可能干扰Ping')
                    self.proxy_warn_lbl.pack(side='right', padx=4)
                else:
                    self.proxy_warn_lbl.pack_forget()
            self.root.after(0, _ui)
        self._run_bg(_task)

    def _on_adapter_selected(self, _e=None):
        idx = self.adapter_combo.current()
        if 0 <= idx < len(self.adapters):
            self._apply_selected_adapter(idx)

    def _apply_selected_adapter(self, idx: int):
        a = self.adapters[idx]
        self.current_adapter = a
        ips = a.get('IPs', [])
        self.nic_info_var.set(
            f"ifIndex: {a['ifIndex']}   |   {a['Desc']}   |   状态: {a['Status']} ({a['LinkSpeed']})   |   "
            f"MAC: {a['Mac']}   |   DHCP: {a['Dhcp']}   |   网关: {a['Gateway'] or '无'}"
        )
        for item in self.ip_tree.get_children():
            self.ip_tree.delete(item)
        for ip_obj in ips:
            self.ip_tree.insert('', 'end', values=(ip_obj['IP'], prefix_to_mask(ip_obj['Prefix']), f"/{ip_obj['Prefix']}"))
        if ips and not (self.dhcp_server and self.dhcp_server.is_running):
            self._autofill_dhcp_from_nic()

    def _get_wlan_adapter(self) -> Optional[Dict]:
        for a in self.adapters:
            if 'WLAN' in a['Name'].upper() or 'WI-FI' in a['Desc'].upper() or 'WIRELESS' in a['Desc'].upper():
                return a
        return None

    def _update_wifi_btn(self):
        wlan = self._get_wlan_adapter()
        if not wlan:
            self.wifi_btn.configure(text='无Wi-Fi', state='disabled')
        elif wlan['Status'] == 'Disabled':
            self.wifi_btn.configure(text='启用Wi-Fi', state='normal')
        else:
            self.wifi_btn.configure(text='禁用Wi-Fi', state='normal')

    def _on_toggle_wifi(self):
        wlan = self._get_wlan_adapter()
        if not wlan:
            return
        enable = (wlan['Status'] == 'Disabled')
        def _task():
            _, msg = set_adapter_enabled(wlan['ifIndex'], enable)
            self.log(f"{'启用' if enable else '禁用'} Wi-Fi ({wlan['Name']}): {msg}")
            self.refresh_adapters()
        self._run_bg(_task)

    def _on_allow_fw(self):
        self._run_bg(lambda: self.log(allow_knx_firewall()[1]))

    def _on_clear_fw(self):
        self._run_bg(lambda: self.log(clear_knx_firewall()[1]))

    # ================= Page 1 回调 =================
    def _on_set_main_ip(self):
        if not self.current_adapter:
            return
        if_idx = self.current_adapter['ifIndex']
        ip = self.main_ip_var.get().strip()
        mask = self.main_mask_var.get().strip() or '255.255.255.0'
        gw = self.main_gw_var.get().strip()
        if not ip:
            messagebox.showwarning('提示', '请输入静态 IP 地址')
            return
        def _task():
            _, msg = set_static_ip(if_idx, ip, mask, gw)
            self.log(f'设置主静态 IP ({ip}/{mask}): {msg}')
            self.refresh_adapters()
        self._run_bg(_task)

    def _on_add_sec_ip(self):
        if not self.current_adapter:
            return
        if_idx = self.current_adapter['ifIndex']
        ip = self.sec_ip_var.get().strip()
        mask = self.sec_mask_var.get().strip() or '255.255.255.0'
        if not ip:
            return
        def _task():
            _, msg = add_secondary_ip(if_idx, ip, mask)
            self.log(f'添加辅助 IP ({ip}/{mask}): {msg}')
            self.refresh_adapters()
        self._run_bg(_task)

    def _quick_add_ip(self, ip: str):
        self.sec_ip_var.set(ip)
        self._on_add_sec_ip()

    def _on_delete_ip(self):
        if not self.current_adapter:
            return
        sel = self.ip_tree.selection()
        if not sel:
            messagebox.showinfo('提示', '请先选中要删除的 IP')
            return
        ip = self.ip_tree.item(sel[0], 'values')[0]
        if_idx = self.current_adapter['ifIndex']
        def _task():
            _, msg = delete_ip(if_idx, ip)
            self.log(f'删除 IP ({ip}): {msg}')
            self.refresh_adapters()
        self._run_bg(_task)

    def _on_set_dhcp(self):
        if not self.current_adapter:
            return
        if_idx = self.current_adapter['ifIndex']
        def _task():
            _, msg = set_dhcp(if_idx)
            self.log(f'切换 DHCP 自动获取: {msg}')
            self.refresh_adapters()
        self._run_bg(_task)

    def _on_backup_nic(self):
        if not self.current_adapter:
            return
        ok, msg = save_adapter_backup(self.current_adapter)
        self.log(msg)
        if ok:
            messagebox.showinfo('备份成功', msg)

    def _on_restore_nic(self):
        if not self.current_adapter:
            return
        if_idx = self.current_adapter['ifIndex']
        def _task():
            ok, msg = restore_adapter_backup(if_idx)
            self.log(msg)
            self.refresh_adapters()
            if not ok:
                self.root.after(0, lambda: messagebox.showwarning('恢复提示', msg))
        self._run_bg(_task)

    def _get_current_first_ip(self) -> Optional[str]:
        if not self.current_adapter:
            return None
        ips = self.current_adapter.get('IPs', [])
        return ips[0]['IP'] if ips else None

    def _pick_local_ip_for(self, target_ip: str) -> str:
        t_prefix = '.'.join(target_ip.split('.')[:3]) + '.'
        if self.current_adapter and self.current_adapter.get('Status') == 'Up':
            for obj in self.current_adapter.get('IPs', []):
                if obj['IP'].startswith(t_prefix):
                    return obj['IP']
        for a in self.adapters:
            if a.get('Status') == 'Up':
                for obj in a.get('IPs', []):
                    if obj['IP'].startswith(t_prefix):
                        return obj['IP']
        return '0.0.0.0'

    def _run_ping(self, ip: str):
        ip = ip.strip()
        if not ip:
            return
        def _task():
            self.log(f'正在 Ping {ip} ...')
            ok, _ = ping_host(ip, count=2, timeout_ms=800)
            self.log(f'Ping {ip} -> {"【通畅】" if ok else "【超时不通】"}')
        self._run_bg(_task)

    def _run_tunnel_test(self, target_ip: str):
        target_ip = target_ip.strip()
        if not target_ip:
            return
        local_ip = self._pick_local_ip_for(target_ip)
        def _task():
            self.log(f'正在测试 KNXnet/IP 隧道握手 -> {target_ip}:3671 (源IP: {local_ip}) ...')
            _, msg = knx_tunnel_test(local_ip, target_ip, 3671)
            self.log(f'隧道测试结果: {msg}')
        self._run_bg(_task)

    # ================= Page 2 回调 =================
    def _on_knx_search(self):
        if not self.current_adapter or not self.current_adapter.get('IPs'):
            messagebox.showwarning('提示', '当前选中网卡没有 IPv4 地址（或未插网线）。')
            return
        ips = [x['IP'] for x in self.current_adapter['IPs']]
        def _task():
            self.log(f'向 224.0.23.12:3671 发送 KNXnet/IP 组播搜索 (源: {ips})...')
            all_found = {}
            for lip in ips:
                try:
                    for item in knx_multicast_search(lip, timeout=2.2):
                        all_found[f"{item['ip']}:{item['port']}"] = item
                except Exception as e:
                    self.log(f'从 {lip} 搜索失败: {e}')
            items = list(all_found.values())
            def _ui():
                for row in self.knx_tree.get_children():
                    self.knx_tree.delete(row)
                for it in items:
                    self.knx_tree.insert('', 'end', values=(it['name'], it['knx_addr'], it['ip'], it['port'], it['mac'], it['serial']))
            self.root.after(0, _ui)
            self.log(f'组播搜索完成，共发现 {len(items)} 台 KNX IP 设备。')
        self._run_bg(_task)

    def _on_test_selected_knx(self):
        sel = self.knx_tree.selection()
        if sel:
            self._run_tunnel_test(self.knx_tree.item(sel[0], 'values')[2])

    def _on_ping_selected_knx(self):
        sel = self.knx_tree.selection()
        if sel:
            self._run_ping(self.knx_tree.item(sel[0], 'values')[2])

    def _on_pktmon_capture(self):
        if not is_admin():
            messagebox.showwarning('需要管理员权限', '抓包功能需管理员权限！')
            return
        try:
            sec = int(self.cap_sec_var.get())
        except ValueError:
            sec = 5
        excl_macs = {a['Mac'] for a in self.adapters if a.get('Mac')}
        self.cap_btn.configure(state='disabled', text='抓包中...')
        def _task():
            ok, results, msg = pktmon_capture_devices(duration_sec=sec, exclude_macs=excl_macs, log_cb=self.log)
            def _ui():
                self.cap_btn.configure(state='normal', text='开始抓包识别默认 IP')
                for row in self.cap_tree.get_children():
                    self.cap_tree.delete(row)
                for r in results:
                    self.cap_tree.insert('', 'end', values=(r['mac'], r['ip'], r['probing_gw'], r['proto'], r['count']))
                if not ok:
                    messagebox.showerror('抓包失败', msg)
            self.root.after(0, _ui)
        self._run_bg(_task)

    def _on_apply_same_subnet(self):
        if not self.current_adapter:
            return
        sel = self.cap_tree.selection()
        if not sel:
            messagebox.showinfo('提示', '请先选中抓包结果中的一条设备记录')
            return
        dev_ip = self.cap_tree.item(sel[0], 'values')[1]
        if not dev_ip or dev_ip in ('0.0.0.0', '-'):
            messagebox.showwarning('提示', '该记录无有效静态 IP（设备可能处于 DHCP 模式）。')
            return
        existing = {x['IP'] for x in self.current_adapter.get('IPs', [])}
        new_ip = suggest_same_subnet_ip(dev_ip, existing)
        if_idx = self.current_adapter['ifIndex']
        def _task():
            self.log(f'为当前网卡追加同网段 IP: {new_ip}/24（匹配设备 {dev_ip}）...')
            _, msg = add_secondary_ip(if_idx, new_ip, '255.255.255.0')
            self.log(f'追加结果: {msg}')
            self.refresh_adapters()
            self._run_ping(dev_ip)
        self._run_bg(_task)

    # ================= Page 3 回调 =================
    def _autofill_dhcp_from_nic(self):
        ip = self._get_current_first_ip()
        if not ip:
            return
        parts = ip.split('.')
        if len(parts) == 4:
            prefix = '.'.join(parts[:3])
            self.dhcp_srv_ip_var.set(ip)
            self.dhcp_start_var.set(f'{prefix}.210')
            self.dhcp_end_var.set(f'{prefix}.220')
            self.dhcp_mask_var.set('255.255.255.0')
            self.dhcp_gw_var.set(f'{prefix}.254')

    def _on_start_dhcp(self):
        if self.dhcp_server and self.dhcp_server.is_running:
            return
        try:
            self.dhcp_server = KnxDhcpServer(
                server_ip=self.dhcp_srv_ip_var.get().strip(),
                pool_start=self.dhcp_start_var.get().strip(),
                pool_end=self.dhcp_end_var.get().strip(),
                subnet_mask=self.dhcp_mask_var.get().strip() or '255.255.255.0',
                gateway_ip=self.dhcp_gw_var.get().strip(),
                log_cb=self.log,
                lease_cb=self._on_leases_updated,
            )
            self.dhcp_server.start()
            self.dhcp_start_btn.configure(state='disabled')
            self.dhcp_stop_btn.configure(state='normal')
            self.dhcp_status_lbl.configure(text=f"● 运行中 ({self.dhcp_srv_ip_var.get().strip()}:67)", bg=C_OK_BG, fg=C_OK)
        except Exception as e:
            messagebox.showerror('启动失败', str(e))

    def _on_stop_dhcp(self):
        if self.dhcp_server:
            self.dhcp_server.stop()
            self.dhcp_server = None
        self.dhcp_start_btn.configure(state='normal')
        self.dhcp_stop_btn.configure(state='disabled')
        self.dhcp_status_lbl.configure(text='● 未启动', bg=C_WARN_BG, fg=C_WARN)

    def _on_leases_updated(self, leases: Dict[str, Dict]):
        def _ui():
            for row in self.lease_tree.get_children():
                self.lease_tree.delete(row)
            for rec in leases.values():
                self.lease_tree.insert('', 'end', values=(rec['mac'], rec['ip'], rec['hostname'], rec['state'], rec['time']))
        self.root.after(0, _ui)

    def _on_ping_lease(self):
        sel = self.lease_tree.selection()
        if sel:
            self._run_ping(self.lease_tree.item(sel[0], 'values')[1])

    def _on_tunnel_lease(self):
        sel = self.lease_tree.selection()
        if sel:
            self._run_tunnel_test(self.lease_tree.item(sel[0], 'values')[1])

    # ================= Page 4 回调（修复假 Ping 通 + 严格三态统计） =================
    def _populate_inspect_table(self, gateways: List[Dict]):
        self.inspect_gateways = gateways
        for row in self.insp_tree.get_children():
            self.insp_tree.delete(row)
        for idx, g in enumerate(gateways):
            dl_txt = '已下载' if g.get('downloaded', True) else '未下载'
            self.insp_tree.insert('', 'end', iid=str(idx), values=(
                g.get('line_name', '-'), g.get('phys', '-'), g.get('name', '-'),
                g.get('ip_addr', '-') or '-', g.get('mac', '-') or '-', dl_txt, '待测', '待测',
            ))
        self.insp_stats_var.set(f'待巡检：{len(gateways)} 台')

    def _on_import_knxproj(self):
        path = filedialog.askopenfilename(title='选择 ETS 工程文件 (.knxproj)', filetypes=[('KNX 工程文件', '*.knxproj'), ('所有文件', '*.*')])
        if not path:
            return
        self._load_knxproj_path(path, password=None)

    def _load_knxproj_path(self, path: str, password: Optional[str] = None):
        self.log(f'正在解析工程文件: {path} ...')

        def _task():
            try:
                parsed = parse_knxproj(path, password=password)

                def _ui():
                    self.parsed_project = parsed
                    self.export_xlsx_btn.configure(state='normal')
                    self.goto_ctrl_btn.configure(state='normal')
                    pname = parsed['project_info'].get('Name', os.path.basename(path))
                    paired_cnt = sum(1 for cp in parsed.get('control_points', []) if cp.get('paired'))
                    self.proj_summary_var.set(
                        f"已加载项目：【{pname}】  |  IP 网关: {len(parsed['ip_routers'])} 台  |  "
                        f"群组地址: {len(parsed['group_addresses'])} 个 (自动配对 {paired_cnt} 路)  |  总设备: {len(parsed['devices'])} 台"
                    )
                    self._populate_inspect_table(parsed['ip_routers'])
                    self.ctrl_panel.load_parsed_project(parsed)

                self.root.after(0, _ui)
                self.log(
                    f"工程解析完成：发现 {len(parsed['ip_routers'])} 台 IP 网关，{len(parsed['group_addresses'])} 个群组地址，"
                    f"生成 {len(parsed.get('control_points', []))} 个控制/监控卡片（已同步至「远程控制 & 总线监听」）。"
                )
            except KnxProjectPasswordError as pe:
                self.log(f'工程文件受密码保护: {pe}')

                def _ask_pwd(err_msg=str(pe)):
                    pwd = simpledialog.askstring(
                        'ETS 工程密码',
                        f'{err_msg}\n\n请输入 ETS 项目密码：',
                        show='*',
                        parent=self.root,
                    )
                    if pwd:
                        self._load_knxproj_path(path, password=pwd)

                self.root.after(0, _ask_pwd)
            except Exception as e:
                self.log(f'解析 .knxproj 失败: {e}')
                self.root.after(0, lambda err=str(e): messagebox.showerror('解析失败', err))

        self._run_bg(_task)

    def _on_export_knxproj_excel(self):
        if not self.parsed_project:
            return
        pname = self.parsed_project['project_info'].get('Name', 'KNX项目')
        out_path = filedialog.asksaveasfilename(
            title='导出 KNX 点表与网关配置 Excel',
            defaultextension='.xlsx',
            initialfile=f'{pname}-KNX对接点表与网关配置.xlsx',
            filetypes=[('Excel 工作簿', '*.xlsx')],
        )
        if not out_path:
            return
        def _task():
            try:
                export_knxproj_to_excel(self.parsed_project, out_path)
                self.log(f'点表 Excel 已导出至: {out_path}')
                self.root.after(0, lambda: messagebox.showinfo('导出成功', f'已成功导出到：\n{out_path}'))
            except Exception as e:
                self.log(f'导出 Excel 失败: {e}')
                self.root.after(0, lambda err=str(e): messagebox.showerror('导出失败', err))
        self._run_bg(_task)

    def _on_import_gw_excel(self):
        path = filedialog.askopenfilename(title='选择包含网关 IP 清单的 Excel', filetypes=[('Excel 文件', '*.xlsx')])
        if not path:
            return
        try:
            gws = load_gateways_from_excel(path)
            if not gws:
                messagebox.showwarning('提示', '未在该 Excel 中识别到有效的网关 IP 列。')
                return
            self._populate_inspect_table(gws)
            self.proj_summary_var.set(f'已从 Excel 加载 {len(gws)} 台网关：{os.path.basename(path)}')
            self.log(f'已从 Excel 导入 {len(gws)} 台网关用于巡检。')
        except Exception as e:
            messagebox.showerror('导入失败', str(e))

    def _on_manual_add_gw(self):
        ip = simpledialog.askstring('手动添加网关 IP', '请输入网关 IP（逗号分隔可批量添加）：', parent=self.root)
        if not ip:
            return
        new_list = list(self.inspect_gateways)
        for token in ip.replace('，', ',').replace(' ', ',').split(','):
            t = token.strip()
            if t and '.' in t:
                new_list.append({'line_name': '手动添加', 'phys': '-', 'name': f'网关-{t}', 'ip_addr': t, 'mac': '-', 'downloaded': True})
        self._populate_inspect_table(new_list)

    def _on_clear_gw_list(self):
        self._populate_inspect_table([])

    def _on_batch_inspect(self):
        if not self.inspect_gateways:
            messagebox.showinfo('提示', '请先导入 .knxproj 文件、Excel 清单或手动添加网关 IP。')
            return

        check_tunnel = self.check_tunnel_var.get()
        bind_nic = self.bind_nic_var.get()
        tun_name = self._has_proxy_tun_up()

        if bind_nic and (not self.current_adapter or self.current_adapter.get('Status') != 'Up'):
            messagebox.showwarning('网卡未连接', '已勾选「绑定当前网卡源IP发包」，但当前目标网卡未连接（Disconnected）。\n请先插上网线或取消勾选该项。')
            return

        if tun_name:
            self.log(f'警告：检测到代理虚拟网卡 [{tun_name}] 处于开启状态！若出现「仅Ping通(1ms)但3671超时」，系代理 TUN 劫持所致，请关闭代理 TUN 模式后重试。')

        bind_src_ip = self._get_current_first_ip() if bind_nic else None
        gws = list(self.inspect_gateways)
        self.inspect_btn.configure(state='disabled', text='巡检中...')
        self.log(f'开始并发批量巡检 {len(gws)} 台 KNX IP 网关（Ping{" + KNX 3671" if check_tunnel else ""}{f", 源IP={bind_src_ip}" if bind_src_ip else ""}）...')

        def inspect_one(idx_gw):
            idx, g = idx_gw
            ip = (g.get('ip_addr') or '').strip()
            if not ip or ip == '-':
                return idx, False, '无IP', False, '跳过'
            src_ip = bind_src_ip or (self._pick_local_ip_for(ip) if bind_nic else None)
            p_ok, p_msg = ping_host_latency(ip, timeout_ms=800, source_ip=src_ip)
            t_ok, t_msg = False, '未检测'
            if check_tunnel:
                local_ip = src_ip or self._pick_local_ip_for(ip)
                t_ok, t_raw = knx_tunnel_test(local_ip, ip, 3671)
                t_msg = '隧道正常' if t_ok else ('超时/不通' if '超时' in t_raw else t_raw[:24])
            if p_ok and check_tunnel and not t_ok and tun_name:
                p_txt = f'疑似代理劫持 ({p_msg})'
            else:
                p_txt = f'通 ({p_msg})' if p_ok else '离线 (超时)'
            return idx, p_ok, p_txt, t_ok, t_msg

        def _task():
            online_cnt = 0
            warn_cnt = 0
            offline_cnt = 0
            with ThreadPoolExecutor(max_workers=12) as pool:
                for idx, p_ok, p_txt, t_ok, t_txt in pool.map(inspect_one, enumerate(gws)):
                    if check_tunnel:
                        if p_ok and t_ok:
                            online_cnt += 1
                            tag = 'online'
                        elif t_ok:
                            online_cnt += 1
                            tag = 'online'
                        elif p_ok:
                            warn_cnt += 1
                            tag = 'warn'
                        else:
                            offline_cnt += 1
                            tag = 'offline'
                    else:
                        if p_ok:
                            online_cnt += 1
                            tag = 'online'
                        else:
                            offline_cnt += 1
                            tag = 'offline'

                    def _upd(i=idx, pt=p_txt, tt=t_txt, tg=tag, on=online_cnt, wn=warn_cnt, off=offline_cnt):
                        if str(i) in self.insp_tree.get_children():
                            vals = list(self.insp_tree.item(str(i), 'values'))
                            vals[6] = pt
                            vals[7] = tt
                            self.insp_tree.item(str(i), values=vals, tags=(tg,))
                        if wn > 0:
                            self.insp_stats_var.set(f'共 {len(gws)} 台 | 在线 {on} | 仅Ping通(异常) {wn} | 离线 {off}')
                        else:
                            self.insp_stats_var.set(f'共 {len(gws)} 台 | 在线 {on} | 离线 {off}')
                    self.root.after(0, _upd)

            self.root.after(0, lambda: self.inspect_btn.configure(state='normal', text='开始批量巡检'))
            self.log(f'批量巡检完成：在线 {online_cnt} 台，仅Ping通/疑似劫持 {warn_cnt} 台，离线 {offline_cnt} 台（共 {len(gws)} 台）。')

        self._run_bg(_task)

    def _on_export_inspect_report(self):
        rows = [self.insp_tree.item(iid, 'values') for iid in self.insp_tree.get_children()]
        if not rows:
            messagebox.showinfo('提示', '当前表格为空，无可导出的巡检结果。')
            return
        now_tag = datetime.now().strftime('%Y%m%d_%H%M%S')
        out_path = filedialog.asksaveasfilename(
            title='导出网关巡检报告 Excel',
            defaultextension='.xlsx',
            initialfile=f'KNX网关巡检报告_{now_tag}.xlsx',
            filetypes=[('Excel 工作簿', '*.xlsx')],
        )
        if not out_path:
            return
        try:
            wb = openpyxl.Workbook()
            ws = wb.active
            ws.title = 'KNX网关巡检报告'
            headers = ['楼层/支线', '物理地址', '设备名称', 'IP地址', 'MAC地址', 'ETS状态', 'Ping状态/延迟', 'KNX隧道(3671)']
            ws.append(headers)
            for ci in range(1, len(headers) + 1):
                c = ws.cell(row=1, column=ci)
                c.font = Font(name='Microsoft YaHei', size=10, bold=True, color='FFFFFF')
                c.fill = PatternFill('solid', fgColor='0072BC')
                c.alignment = Alignment(horizontal='center', vertical='center')
            for r in rows:
                ws.append(list(r))
            for col_i, w in enumerate([14, 10, 18, 16, 19, 10, 20, 22], start=1):
                ws.column_dimensions[openpyxl.utils.get_column_letter(col_i)].width = w
            wb.save(out_path)
            self.log(f'巡检报告已导出至: {out_path}')
            messagebox.showinfo('导出成功', f'巡检报告已保存至：\n{out_path}')
        except Exception as e:
            messagebox.showerror('导出失败', str(e))

    def _on_close(self):
        if hasattr(self, 'ctrl_panel') and self.ctrl_panel:
            self.ctrl_panel.shutdown()
        if self.dhcp_server:
            self.dhcp_server.stop()
        self.root.destroy()


def main():
    enable_dpi_awareness()
    root = tk.Tk()
    KnxDebugApp(root)
    root.mainloop()


if __name__ == '__main__':
    main()
