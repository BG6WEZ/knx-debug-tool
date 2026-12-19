# -*- coding: utf-8 -*-
"""
页签 5：KNX 远程控制与总线监听面板
- 导入任意 ETS5/ETS6 .knxproj（含加密工程密码弹窗）自动生成楼层/区域导航树与交互控件
- 按 DPT 自动渲染：开关(1.001)、调光滑块(5.001)、场景一键触发(17.001/18.001)、窗帘(1.008/1.009)、传感器(9.xxx)
- 自动合并配对的控制地址与反馈地址，实时亮灭状态灯与数值回显
- 多网关按支线自动路由 + 单网关强制覆盖 + 组播 Routing 三模式切换
- 内置 9600 bps 发送队列限流 + 安全模式(仅监听)防误触 + 实时总线报文监听台 + 手动发报调试
"""

import threading
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Callable, Dict, List, Optional

from knx_client import KnxConnectionManager, KnxTelegram, decode_dpt

# 与 app.py 保持一致的华康洁净视觉色板
C_BG = '#F7FAFC'
C_SURFACE = '#FFFFFF'
C_BORDER = '#DCE7F2'
C_BRAND_BLUE = '#0068B7'
C_BRAND_BLUE_HOVER = '#005396'
C_BRAND_GREEN = '#3B9C3E'
C_TEXT = '#1E293B'
C_TEXT_SUB = '#475569'
C_TEXT_MUTED = '#64748B'
C_OK = '#1F7A4C'
C_OK_BG = '#ECFDF3'
C_WARN = '#A16207'
C_WARN_BG = '#FEF7E6'
C_ERR = '#DC2626'
C_ERR_BG = '#FEF2F2'
C_TAG_BG = '#EFF6FF'
C_TAG_FG = '#1D4ED8'
C_LED_ON = '#22C55E'
C_LED_OFF = '#94A3B8'
C_LED_UNK = '#F59E0B'

PAGE_SIZE = 36
MAX_MONITOR_ROWS = 500


class KnxControlPanel(tk.Frame):
    """页签 5 主面板组件，可直接嵌入 app.py 的页面容器中"""

    def __init__(
        self,
        parent,
        root: tk.Tk,
        log_cb: Callable[[str], None],
        local_ip_resolver: Callable[[str], str],
        on_import_request: Callable[[], None],
    ):
        super().__init__(parent, bg=C_BG)
        self.root = root
        self.log = log_cb
        self._on_import_request = on_import_request

        self.parsed_project: Optional[Dict] = None
        self.control_points: List[Dict] = []
        self.ga_lookup: Dict[str, Dict] = {}
        self.ga_states: Dict[str, Dict] = {}  # ga_str -> {'value', 'display', 'ts'}
        self._card_updaters: Dict[str, List[Callable[[Dict], None]]] = {}  # ga_str -> callbacks
        self._node_meta: Dict[str, Dict] = {}  # tree iid -> {'name', 'range_id', 'gw_ip', 'gw_name'}

        self._selected_range_id: Optional[str] = None  # None 表示全部点位
        self._current_filtered: List[Dict] = []
        self._current_page: int = 0
        self._monitor_rows: List[KnxTelegram] = []
        self._monitor_paused = tk.BooleanVar(value=False)

        self.conn_mgr = KnxConnectionManager(
            local_ip_resolver=local_ip_resolver,
            on_telegram=self._handle_telegram_bg,
            on_state=self._handle_conn_state_bg,
            on_log=self.log,
        )

        self._build_ui()

    # ==================== UI 构建 ====================

    def _build_ui(self):
        # 1. 顶部连接与安全控制栏
        top_card = tk.Frame(self, bg=C_SURFACE, highlightbackground=C_BORDER, highlightthickness=1)
        top_card.pack(fill='x', pady=(0, 8))

        r1 = tk.Frame(top_card, bg=C_SURFACE, padx=12, pady=8)
        r1.pack(fill='x')

        ttk.Button(r1, text='导入 .knxproj', style='Primary.TButton', command=self._on_import_request).pack(side='left', padx=(0, 8))

        tk.Label(r1, text='通信模式:', bg=C_SURFACE, fg=C_TEXT_SUB, font=('Microsoft YaHei UI', 9)).pack(side='left', padx=(2, 4))
        self.mode_var = tk.StringVar(value='自动按支线路由 (Tunneling)')
        self.mode_combo = ttk.Combobox(
            r1, textvariable=self.mode_var, state='readonly', width=24,
            values=[
                '自动按支线路由 (Tunneling)',
                '指定单一网关 (Tunneling)',
                '组播 Routing (224.0.23.12)',
            ],
        )
        self.mode_combo.pack(side='left', padx=(0, 8))
        self.mode_combo.bind('<<ComboboxSelected>>', self._on_mode_changed)

        tk.Label(r1, text='目标网关:', bg=C_SURFACE, fg=C_TEXT_SUB, font=('Microsoft YaHei UI', 9)).pack(side='left', padx=(2, 4))
        self.gw_var = tk.StringVar(value='')
        self.gw_combo = ttk.Combobox(r1, textvariable=self.gw_var, width=26)
        self.gw_combo.pack(side='left', padx=(0, 6))
        self.gw_combo.bind('<<ComboboxSelected>>', self._on_gw_changed)
        self.gw_combo.bind('<FocusOut>', self._on_gw_changed)

        ttk.Button(r1, text='连接', style='Secondary.TButton', width=6, command=self._on_connect_clicked).pack(side='left', padx=2)
        ttk.Button(r1, text='断开全部', style='Danger.TButton', width=9, command=self._on_disconnect_all).pack(side='left', padx=2)

        self.conn_badge = tk.Label(
            r1, text='● 未连接', bg=C_WARN_BG, fg=C_WARN,
            font=('Microsoft YaHei UI', 8, 'bold'), padx=8, pady=3,
        )
        self.conn_badge.pack(side='right')

        tk.Frame(top_card, height=1, bg='#EEF2F6').pack(fill='x')

        r2 = tk.Frame(top_card, bg='#FAFBFD', padx=12, pady=6)
        r2.pack(fill='x')

        # 安全模式开关（默认开启，防止现场巡检误触）
        self.safe_mode_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            r2, text='安全模式 (仅监听/读取，防误触)', variable=self.safe_mode_var,
            command=self._on_safe_mode_toggle,
        ).pack(side='left', padx=(0, 10))

        self.safe_badge = tk.Label(
            r2, text='🔒 写操作已锁定', bg=C_WARN_BG, fg=C_WARN,
            font=('Microsoft YaHei UI', 8, 'bold'), padx=8, pady=2,
        )
        self.safe_badge.pack(side='left', padx=(0, 12))

        tk.Label(r2, text='总线限流(ms/帧):', bg='#FAFBFD', fg=C_TEXT_SUB, font=('Microsoft YaHei UI', 8)).pack(side='left', padx=(4, 4))
        self.rate_var = tk.StringVar(value='80')
        rate_spin = ttk.Spinbox(r2, from_=40, to=250, increment=10, textvariable=self.rate_var, width=5, command=self._on_rate_changed)
        rate_spin.pack(side='left', padx=(0, 12))
        rate_spin.bind('<FocusOut>', lambda _e: self._on_rate_changed())

        self.proj_badge_var = tk.StringVar(value='尚未导入工程（可在底部手动发报条直接调试任意群组地址）')
        self.proj_badge_lbl = tk.Label(r2, textvariable=self.proj_badge_var, bg='#FAFBFD', fg=C_TEXT_SUB, font=('Microsoft YaHei UI', 8))
        self.proj_badge_lbl.pack(side='right')

        # 2. 主体左右分栏
        main_pane = tk.PanedWindow(self, orient='horizontal', bg=C_BG, sashwidth=6, sashrelief='flat', bd=0)
        main_pane.pack(fill='both', expand=True)

        # ---- 左侧：群组导航树 ----
        left_card = tk.Frame(main_pane, bg=C_SURFACE, highlightbackground=C_BORDER, highlightthickness=1)
        main_pane.add(left_card, width=265, minsize=210)

        lf_hdr = tk.Frame(left_card, bg=C_SURFACE, padx=10, pady=8)
        lf_hdr.pack(fill='x')
        tk.Label(lf_hdr, text='楼层 / 群组导航', bg=C_SURFACE, fg=C_TEXT, font=('Microsoft YaHei UI', 9, 'bold')).pack(side='left')
        self.pair_stat_lbl = tk.Label(lf_hdr, text='', bg=C_SURFACE, fg=C_OK, font=('Microsoft YaHei UI', 8))
        self.pair_stat_lbl.pack(side='right')

        tk.Frame(left_card, height=1, bg='#EEF2F6').pack(fill='x')

        # 搜索与类型过滤
        flt = tk.Frame(left_card, bg=C_SURFACE, padx=8, pady=6)
        flt.pack(fill='x')
        self.search_var = tk.StringVar()
        self.search_var.trace_add('write', lambda *_: self._apply_filter_and_render(reset_page=True))
        s_ent = ttk.Entry(flt, textvariable=self.search_var)
        s_ent.pack(fill='x', pady=(0, 5))
        # 简易占位提示标签
        row_type = tk.Frame(flt, bg=C_SURFACE)
        row_type.pack(fill='x')
        tk.Label(row_type, text='筛选:', bg=C_SURFACE, fg=C_TEXT_MUTED, font=('Microsoft YaHei UI', 8)).pack(side='left', padx=(0, 4))
        self.kind_filter_var = tk.StringVar(value='全部类型')
        kind_cb = ttk.Combobox(
            row_type, textvariable=self.kind_filter_var, state='readonly', width=14,
            values=['全部类型', '开关 (1.001)', '调光 (5.001)', '场景 (17/18)', '窗帘/开合', '传感器/只读'],
        )
        kind_cb.pack(side='left', fill='x', expand=True)
        kind_cb.bind('<<ComboboxSelected>>', lambda _e: self._apply_filter_and_render(reset_page=True))

        tree_wrap = tk.Frame(left_card, bg=C_SURFACE)
        tree_wrap.pack(fill='both', expand=True, padx=4, pady=(0, 6))
        self.group_tree_ui = ttk.Treeview(tree_wrap, show='tree', selectmode='browse', style='Modern.Treeview')
        t_scroll = ttk.Scrollbar(tree_wrap, orient='vertical', command=self.group_tree_ui.yview)
        self.group_tree_ui.configure(yscrollcommand=t_scroll.set)
        self.group_tree_ui.pack(side='left', fill='both', expand=True)
        t_scroll.pack(side='right', fill='y')
        self.group_tree_ui.bind('<<TreeviewSelect>>', self._on_tree_selected)

        # ---- 右侧：上下分栏（控制面板 + 实时总线监听台） ----
        right_pane = tk.PanedWindow(main_pane, orient='vertical', bg=C_BG, sashwidth=6, sashrelief='flat', bd=0)
        main_pane.add(right_pane, minsize=520)

        # 上半区：自适应点位控制面板
        ctrl_card = tk.Frame(right_pane, bg=C_SURFACE, highlightbackground=C_BORDER, highlightthickness=1)
        right_pane.add(ctrl_card, height=340, minsize=210)

        c_hdr = tk.Frame(ctrl_card, bg=C_SURFACE, padx=12, pady=7)
        c_hdr.pack(fill='x')
        self.grp_title_var = tk.StringVar(value='控制面板（请先导入 .knxproj）')
        tk.Label(c_hdr, textvariable=self.grp_title_var, bg=C_SURFACE, fg=C_TEXT, font=('Microsoft YaHei UI', 9, 'bold')).pack(side='left')

        self.grp_gw_lbl = tk.Label(c_hdr, text='', bg=C_TAG_BG, fg=C_TAG_FG, font=('Consolas', 8, 'bold'), padx=6, pady=2)
        self.grp_gw_lbl.pack(side='left', padx=8)

        # 分组快捷动作
        ttk.Button(c_hdr, text='全关', style='Secondary.TButton', width=5, command=lambda: self._batch_switch_group(False)).pack(side='right', padx=2)
        ttk.Button(c_hdr, text='全开', style='Secondary.TButton', width=5, command=lambda: self._batch_switch_group(True)).pack(side='right', padx=2)
        ttk.Button(c_hdr, text='读取本组状态', style='Primary.TButton', command=self._read_current_group_states).pack(side='right', padx=(2, 6))

        tk.Frame(ctrl_card, height=1, bg='#EEF2F6').pack(fill='x')

        # 可滚动卡片容器
        canvas_wrap = tk.Frame(ctrl_card, bg=C_BG)
        canvas_wrap.pack(fill='both', expand=True)

        self.cards_canvas = tk.Canvas(canvas_wrap, bg=C_BG, highlightthickness=0, bd=0)
        self.cards_vscroll = ttk.Scrollbar(canvas_wrap, orient='vertical', command=self.cards_canvas.yview)
        self.cards_inner = tk.Frame(self.cards_canvas, bg=C_BG, padx=8, pady=8)
        self._canvas_win = self.cards_canvas.create_window((0, 0), window=self.cards_inner, anchor='nw')
        self.cards_canvas.configure(yscrollcommand=self.cards_vscroll.set)

        self.cards_canvas.pack(side='left', fill='both', expand=True)
        self.cards_vscroll.pack(side='right', fill='y')

        self.cards_inner.bind('<Configure>', lambda _e: self.cards_canvas.configure(scrollregion=self.cards_canvas.bbox('all')))
        self.cards_canvas.bind('<Configure>', self._on_canvas_resize)
        self.cards_canvas.bind('<Enter>', lambda _e: self.cards_canvas.bind_all('<MouseWheel>', self._on_mousewheel))
        self.cards_canvas.bind('<Leave>', lambda _e: self.cards_canvas.unbind_all('<MouseWheel>'))

        # 分页栏（点位较多时保持界面秒开零卡顿）
        self.page_bar = tk.Frame(ctrl_card, bg='#FAFBFD', padx=10, pady=4)
        self.page_bar.pack(fill='x')
        self.page_info_var = tk.StringVar(value='共 0 个可控/监控点位')
        tk.Label(self.page_bar, textvariable=self.page_info_var, bg='#FAFBFD', fg=C_TEXT_MUTED, font=('Microsoft YaHei UI', 8)).pack(side='left')
        self.next_page_btn = ttk.Button(self.page_bar, text='下一页', style='Secondary.TButton', width=7, command=self._next_page)
        self.next_page_btn.pack(side='right', padx=2)
        self.prev_page_btn = ttk.Button(self.page_bar, text='上一页', style='Secondary.TButton', width=7, command=self._prev_page)
        self.prev_page_btn.pack(side='right', padx=2)

        # 下半区：实时 KNX 总线监听台 + 手动发报条
        mon_card = tk.Frame(right_pane, bg=C_SURFACE, highlightbackground=C_BORDER, highlightthickness=1)
        right_pane.add(mon_card, height=200, minsize=145)

        m_hdr = tk.Frame(mon_card, bg=C_SURFACE, padx=10, pady=5)
        m_hdr.pack(fill='x')
        tk.Label(m_hdr, text='实时 KNX 总线报文监听', bg=C_SURFACE, fg=C_TEXT, font=('Microsoft YaHei UI', 9, 'bold')).pack(side='left', padx=(0, 10))

        tk.Label(m_hdr, text='过滤:', bg=C_SURFACE, fg=C_TEXT_MUTED, font=('Microsoft YaHei UI', 8)).pack(side='left', padx=(0, 4))
        self.mon_filter_var = tk.StringVar()
        self.mon_filter_var.trace_add('write', lambda *_: self._refresh_monitor_view())
        ttk.Entry(m_hdr, textvariable=self.mon_filter_var, width=16).pack(side='left', padx=(0, 8))

        ttk.Checkbutton(m_hdr, text='暂停滚动', variable=self._monitor_paused).pack(side='left', padx=(0, 8))
        ttk.Button(m_hdr, text='清空报文', style='Secondary.TButton', width=8, command=self._clear_monitor).pack(side='right')

        # 手动发报调试条（不导入工程也能随时测任意 GA）
        m_send = tk.Frame(mon_card, bg='#FAFBFD', padx=10, pady=4)
        m_send.pack(fill='x')
        tk.Label(m_send, text='手动调试:', bg='#FAFBFD', fg=C_TEXT_SUB, font=('Microsoft YaHei UI', 8, 'bold')).pack(side='left', padx=(0, 6))
        tk.Label(m_send, text='GA', bg='#FAFBFD', fg=C_TEXT_MUTED, font=('Microsoft YaHei UI', 8)).pack(side='left')
        self.manual_ga_var = tk.StringVar(value='0/0/1')
        ttk.Entry(m_send, textvariable=self.manual_ga_var, width=10).pack(side='left', padx=(3, 8))

        tk.Label(m_send, text='DPT', bg='#FAFBFD', fg=C_TEXT_MUTED, font=('Microsoft YaHei UI', 8)).pack(side='left')
        self.manual_dpt_var = tk.StringVar(value='1.001')
        ttk.Combobox(
            m_send, textvariable=self.manual_dpt_var, state='readonly', width=9,
            values=['1.001', '5.001', '18.001', '17.001', '1.008', '9.001', 'Raw'],
        ).pack(side='left', padx=(3, 8))

        tk.Label(m_send, text='值', bg='#FAFBFD', fg=C_TEXT_MUTED, font=('Microsoft YaHei UI', 8)).pack(side='left')
        self.manual_val_var = tk.StringVar(value='1')
        ttk.Entry(m_send, textvariable=self.manual_val_var, width=10).pack(side='left', padx=(3, 8))

        ttk.Button(m_send, text='下发 Write', style='Primary.TButton', command=self._on_manual_write).pack(side='left', padx=2)
        ttk.Button(m_send, text='读取 Read', style='Secondary.TButton', command=self._on_manual_read).pack(side='left', padx=2)

        tk.Frame(mon_card, height=1, bg='#EEF2F6').pack(fill='x')

        mon_wrap = tk.Frame(mon_card, bg=C_SURFACE)
        mon_wrap.pack(fill='both', expand=True)
        m_cols = ('time', 'dir', 'gw', 'src', 'ga', 'name', 'apci', 'val', 'hex')
        self.mon_tree = ttk.Treeview(mon_wrap, columns=m_cols, show='headings', height=5, style='Modern.Treeview')
        for cid, txt, w, anc in [
            ('time', '时间', 82, 'center'),
            ('dir', '方向', 48, 'center'),
            ('gw', '网关IP', 105, 'center'),
            ('src', '源地址', 66, 'center'),
            ('ga', '群组地址', 78, 'center'),
            ('name', '点位名称', 145, 'w'),
            ('apci', '类型', 66, 'center'),
            ('val', '解析值', 110, 'center'),
            ('hex', 'Raw Hex', 75, 'center'),
        ]:
            self.mon_tree.heading(cid, text=txt)
            self.mon_tree.column(cid, width=w, anchor=anc)
        self.mon_tree.tag_configure('tx', foreground=C_BRAND_BLUE)
        self.mon_tree.tag_configure('rx', foreground=C_OK)
        self.mon_tree.tag_configure('con', foreground=C_TEXT_MUTED)
        self.mon_tree.tag_configure('read', foreground=C_WARN)

        m_scroll = ttk.Scrollbar(mon_wrap, orient='vertical', command=self.mon_tree.yview)
        self.mon_tree.configure(yscrollcommand=m_scroll.set)
        self.mon_tree.pack(side='left', fill='both', expand=True)
        m_scroll.pack(side='right', fill='y')

        self._render_empty_placeholder()

    def _on_canvas_resize(self, event):
        self.cards_canvas.itemconfigure(self._canvas_win, width=event.width)

    def _on_mousewheel(self, event):
        try:
            self.cards_canvas.yview_scroll(int(-1 * (event.delta / 120)), 'units')
        except Exception:
            pass

    # ==================== 加载工程 & 树生成 ====================

    def load_parsed_project(self, parsed: Dict):
        """接收 parse_knxproj() 的完整结果，自动构建导航树、网关下拉和自适应控制卡片"""
        self.parsed_project = parsed
        self.control_points = list(parsed.get('control_points', []))
        self.ga_lookup = dict(parsed.get('ga_lookup', {}))
        self.ga_states.clear()
        self._selected_range_id = None
        self._current_page = 0

        self.conn_mgr.set_ga_style(parsed.get('ga_style', 'ThreeLevel'))

        # 填充网关列表
        routers = parsed.get('ip_routers', [])
        gw_items = []
        for r in routers:
            ip = (r.get('ip_addr') or '').strip()
            if ip:
                gw_items.append(f"{ip}  ({r.get('line_name', '')} {r.get('phys', '')})")
        self.gw_combo['values'] = gw_items
        if gw_items:
            self.gw_combo.current(0)
            self.conn_mgr.fixed_gateway_ip = self._extract_gw_ip(gw_items[0])

        # 更新工程摘要 & 加密提醒
        pname = parsed.get('project_info', {}).get('Name', 'KNX项目')
        paired_cnt = sum(1 for cp in self.control_points if cp.get('paired'))
        style_txt = parsed.get('ga_style', 'ThreeLevel')
        sec_hint = '  ⚠ 含加密网关(IP Secure需.knxkeys)' if parsed.get('has_secure_gateways') else ''
        self.proj_badge_var.set(
            f'项目: {pname} ({style_txt}) | 卡片 {len(self.control_points)} 个 | 网关 {len(routers)} 台{sec_hint}'
        )
        self.pair_stat_lbl.configure(text=f'自动配对 {paired_cnt} 路' if paired_cnt else '')
        if parsed.get('has_secure_gateways'):
            self.log('[KNX 控制] 提示：检测到工程中存在启用 KNX IP Secure 的网关，明文隧道仅适用于未加密网关；加密网关需使用 .knxkeys 密钥文件。')

        # 统计每个 GroupRange 下的卡片数与主要网关
        range_cp_counts: Dict[str, int] = {}
        range_gw_map: Dict[str, str] = {}
        for cp in self.control_points:
            for rid in cp.get('range_path', []):
                range_cp_counts[rid] = range_cp_counts.get(rid, 0) + 1
                if rid not in range_gw_map and cp.get('target_gw_ip'):
                    range_gw_map[rid] = cp['target_gw_ip']

        # 构建左侧 GroupRange 导航树
        for iid in self.group_tree_ui.get_children():
            self.group_tree_ui.delete(iid)
        self._node_meta.clear()

        root_iid = '__ALL__'
        self.group_tree_ui.insert('', 'end', iid=root_iid, text=f'全部点位 ({len(self.control_points)})', open=True)
        self._node_meta[root_iid] = {'name': '全部点位', 'range_id': None, 'gw_ip': '', 'gw_name': ''}

        def add_nodes(parent_iid: str, nodes: List[Dict]):
            for nd in nodes:
                rid = nd['id']
                cnt = range_cp_counts.get(rid, 0)
                gw_ip = range_gw_map.get(rid, '')
                gw_suffix = f' [{gw_ip.split(".")[-2]}.{gw_ip.split(".")[-1]}]' if gw_ip and '.' in gw_ip else ''
                label = f"{nd['name']} ({cnt})"
                iid = f'gr::{rid}'
                self.group_tree_ui.insert(parent_iid, 'end', iid=iid, text=label, open=(nd.get('level', 0) == 0))
                self._node_meta[iid] = {
                    'name': nd['name'],
                    'range_id': rid,
                    'gw_ip': gw_ip,
                    'gw_name': gw_suffix,
                }
                if nd.get('children'):
                    add_nodes(iid, nd['children'])

        add_nodes(root_iid, parsed.get('group_tree', []))
        self.group_tree_ui.selection_set(root_iid)
        self._apply_filter_and_render(reset_page=True)

    # ==================== 筛选、分页与自适应卡片渲染 ====================

    def _on_tree_selected(self, _e=None):
        sel = self.group_tree_ui.selection()
        if not sel:
            return
        meta = self._node_meta.get(sel[0], {})
        self._selected_range_id = meta.get('range_id')
        self._apply_filter_and_render(reset_page=True)

    def _apply_filter_and_render(self, reset_page: bool = False):
        if reset_page:
            self._current_page = 0

        kw = self.search_var.get().strip().lower()
        kflt = self.kind_filter_var.get()
        kind_map = {
            '开关 (1.001)': {'switch'},
            '调光 (5.001)': {'dimmer', 'dim_rel'},
            '场景 (17/18)': {'scene'},
            '窗帘/开合': {'blind'},
            '传感器/只读': {'sensor', 'feedback'},
        }
        allowed_kinds = kind_map.get(kflt)

        filtered = []
        for cp in self.control_points:
            if self._selected_range_id is not None and self._selected_range_id not in cp.get('range_path', []):
                continue
            if allowed_kinds and cp['kind'] not in allowed_kinds:
                continue
            if kw:
                hay = f"{cp['name']} {cp['ctrl_ga']} {cp['fb_ga']} {cp['devices_summary']} {cp['target_gw_ip']}".lower()
                if kw not in hay:
                    continue
            filtered.append(cp)

        self._current_filtered = filtered

        # 更新分组标题与推荐网关
        sel = self.group_tree_ui.selection()
        grp_name = self._node_meta.get(sel[0], {}).get('name', '全部点位') if sel else '全部点位'
        self.grp_title_var.set(f'{grp_name}（共 {len(filtered)} 项）')

        gw_ips = sorted({cp['target_gw_ip'] for cp in filtered if cp.get('target_gw_ip')})
        if self.conn_mgr.mode == 'routing':
            self.grp_gw_lbl.configure(text='路由模式: 224.0.23.12', bg=C_OK_BG, fg=C_OK)
        elif self.conn_mgr.mode == 'single':
            fip = self.conn_mgr.fixed_gateway_ip or '未指定'
            self.grp_gw_lbl.configure(text=f'指定网关: {fip}', bg=C_TAG_BG, fg=C_TAG_FG)
        elif len(gw_ips) == 1:
            self.grp_gw_lbl.configure(text=f'自动路由网关: {gw_ips[0]}', bg=C_TAG_BG, fg=C_TAG_FG)
        elif len(gw_ips) > 1:
            self.grp_gw_lbl.configure(text=f'跨 {len(gw_ips)} 台网关自动路由', bg=C_TAG_BG, fg=C_TAG_FG)
        else:
            self.grp_gw_lbl.configure(text='未绑定网关IP', bg=C_WARN_BG, fg=C_WARN)

        self._render_current_page()

    def _render_empty_placeholder(self):
        for w in self.cards_inner.winfo_children():
            w.destroy()
        self._card_updaters.clear()
        box = tk.Frame(self.cards_inner, bg=C_SURFACE, highlightbackground=C_BORDER, highlightthickness=1, padx=24, pady=28)
        box.pack(fill='x', padx=16, pady=24)
        tk.Label(
            box, text='导入任意 ETS5/ETS6 .knxproj 文件，自动生成楼层远程控制面板',
            bg=C_SURFACE, fg=C_TEXT, font=('Microsoft YaHei UI', 10, 'bold'),
        ).pack(pady=(0, 6))
        tk.Label(
            box,
            text='• 自动适配三级/二级/自由格式群组树    • 按执行器通道与标志位自动合二为一配对「控制 + 反馈」\n'
                 '• 多楼层 IP 路由器按支线自动路由    • 支持开关(1.001) / 调光(5.001) / 场景(17/18) / 窗帘(1.008) / 传感器(9.x)',
            bg=C_SURFACE, fg=C_TEXT_MUTED, font=('Microsoft YaHei UI', 9), justify='center',
        ).pack()

    def _render_current_page(self):
        for w in self.cards_inner.winfo_children():
            w.destroy()
        self._card_updaters.clear()

        total = len(self._current_filtered)
        if not self.parsed_project:
            self._render_empty_placeholder()
            self.page_info_var.set('尚未导入工程')
            self.prev_page_btn.configure(state='disabled')
            self.next_page_btn.configure(state='disabled')
            return

        if total == 0:
            tk.Label(self.cards_inner, text='当前分组或筛选条件下没有匹配的点位。', bg=C_BG, fg=C_TEXT_MUTED, font=('Microsoft YaHei UI', 9)).pack(pady=30)
            self.page_info_var.set('共 0 项')
            self.prev_page_btn.configure(state='disabled')
            self.next_page_btn.configure(state='disabled')
            return

        total_pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
        self._current_page = max(0, min(self._current_page, total_pages - 1))
        start = self._current_page * PAGE_SIZE
        slice_items = self._current_filtered[start:start + PAGE_SIZE]

        self.page_info_var.set(f'第 {self._current_page + 1}/{total_pages} 页 · 显示 {start + 1}~{start + len(slice_items)} / 共 {total} 项')
        self.prev_page_btn.configure(state='normal' if self._current_page > 0 else 'disabled')
        self.next_page_btn.configure(state='normal' if self._current_page < total_pages - 1 else 'disabled')

        # 2 列自适应卡片网格
        self.cards_inner.columnconfigure(0, weight=1, uniform='col')
        self.cards_inner.columnconfigure(1, weight=1, uniform='col')

        for idx, cp in enumerate(slice_items):
            r, c = divmod(idx, 2)
            card = self._build_point_card(self.cards_inner, cp)
            card.grid(row=r, column=c, sticky='nsew', padx=5, pady=5)

        self.cards_canvas.yview_moveto(0)

    def _prev_page(self):
        if self._current_page > 0:
            self._current_page -= 1
            self._render_current_page()

    def _next_page(self):
        total_pages = max(1, (len(self._current_filtered) + PAGE_SIZE - 1) // PAGE_SIZE)
        if self._current_page < total_pages - 1:
            self._current_page += 1
            self._render_current_page()

    def _register_updater(self, ga_str: str, fn: Callable[[Dict], None]):
        if not ga_str:
            return
        self._card_updaters.setdefault(ga_str, []).append(fn)
        # 若已有缓存状态，立刻回显
        if ga_str in self.ga_states:
            fn(self.ga_states[ga_str])

    def _build_point_card(self, parent, cp: Dict) -> tk.Frame:
        card = tk.Frame(parent, bg=C_SURFACE, highlightbackground=C_BORDER, highlightthickness=1, padx=10, pady=8)

        # 顶部信息行：名称 + 状态灯/值 + DPT 徽章
        top = tk.Frame(card, bg=C_SURFACE)
        top.pack(fill='x')

        kind = cp['kind']
        led_lbl = None
        state_lbl = None

        if kind in ('switch', 'blind', 'feedback'):
            led_lbl = tk.Label(top, text='●', bg=C_SURFACE, fg=C_LED_UNK, font=('Microsoft YaHei UI', 11))
            led_lbl.pack(side='left', padx=(0, 4))

        tk.Label(top, text=cp['name'], bg=C_SURFACE, fg=C_TEXT, font=('Microsoft YaHei UI', 9, 'bold')).pack(side='left')

        dpt_txt = f"DPT {cp['dpt_code']}" + ('*' if cp.get('dpt_inferred') else '')
        tk.Label(top, text=dpt_txt, bg='#F1F5F9', fg=C_TEXT_SUB, font=('Consolas', 7, 'bold'), padx=5, pady=1).pack(side='right')

        if kind in ('switch', 'blind', 'feedback', 'dimmer', 'sensor'):
            state_lbl = tk.Label(top, text='未知', bg='#F8FAFC', fg=C_TEXT_MUTED, font=('Microsoft YaHei UI', 8, 'bold'), padx=6, pady=1)
            state_lbl.pack(side='right', padx=(0, 4))

        # 第二行：地址与路由元信息
        meta_row = tk.Frame(card, bg=C_SURFACE)
        meta_row.pack(fill='x', pady=(3, 6))
        addr_parts = []
        if cp['ctrl_ga']:
            addr_parts.append(f"控:{cp['ctrl_ga']}")
        if cp['fb_ga']:
            addr_parts.append(f"反:{cp['fb_ga']}")
        if cp['target_gw_ip']:
            addr_parts.append(f"GW:{cp['target_gw_ip']}")
        tk.Label(meta_row, text='  '.join(addr_parts), bg=C_SURFACE, fg=C_TEXT_MUTED, font=('Consolas', 8)).pack(side='left')

        if cp.get('paired'):
            tk.Label(meta_row, text='已配对', bg=C_OK_BG, fg=C_OK, font=('Microsoft YaHei UI', 7, 'bold'), padx=4, pady=0).pack(side='right')
        elif cp.get('readonly'):
            tk.Label(meta_row, text='只读', bg='#F1F5F9', fg=C_TEXT_SUB, font=('Microsoft YaHei UI', 7, 'bold'), padx=4, pady=0).pack(side='right')

        # 第三行：按 DPT 类型动态渲染交互控件
        ctrl_row = tk.Frame(card, bg=C_SURFACE)
        ctrl_row.pack(fill='x')

        watch_ga = cp['fb_ga'] or cp['ctrl_ga']

        if kind == 'switch':
            ttk.Button(
                ctrl_row, text='开 ON', style='Primary.TButton', width=8,
                command=lambda p=cp: self._send_write(p['ctrl_ga'], p['dpt_code'] or '1.001', 1, p['target_gw_ip'], p['name']),
            ).pack(side='left', padx=(0, 4))
            ttk.Button(
                ctrl_row, text='关 OFF', style='Secondary.TButton', width=8,
                command=lambda p=cp: self._send_write(p['ctrl_ga'], p['dpt_code'] or '1.001', 0, p['target_gw_ip'], p['name']),
            ).pack(side='left', padx=(0, 4))
            ttk.Button(
                ctrl_row, text='读状态', style='Secondary.TButton', width=7,
                command=lambda p=cp, g=watch_ga: self._send_read(g, p['dpt_code'] or '1.001', p['target_gw_ip'], p['name']),
            ).pack(side='right')

            def _upd_sw(st: Dict, led=led_lbl, lbl=state_lbl):
                val = bool(st.get('value'))
                if led:
                    led.configure(fg=C_LED_ON if val else C_LED_OFF)
                if lbl:
                    lbl.configure(
                        text='开启' if val else '关闭',
                        bg=C_OK_BG if val else '#F1F5F9',
                        fg=C_OK if val else C_TEXT_MUTED,
                    )

            self._register_updater(watch_ga, _upd_sw)

        elif kind == 'dimmer':
            slider_var = tk.DoubleVar(value=0.0)
            pct_lbl = state_lbl
            scale = ttk.Scale(ctrl_row, from_=0, to=100, orient='horizontal', variable=slider_var)
            scale.pack(side='left', fill='x', expand=True, padx=(0, 6))

            def _on_drag(val_str, lbl=pct_lbl):
                if lbl:
                    lbl.configure(text=f'{int(round(float(val_str)))}%', bg=C_TAG_BG, fg=C_TAG_FG)

            scale.configure(command=_on_drag)
            scale.bind(
                '<ButtonRelease-1>',
                lambda _e, p=cp, v=slider_var: self._send_write(
                    p['ctrl_ga'], '5.001', int(round(v.get())), p['target_gw_ip'], p['name']
                ),
            )
            ttk.Button(
                ctrl_row, text='读', style='Secondary.TButton', width=4,
                command=lambda p=cp, g=watch_ga: self._send_read(g, '5.001', p['target_gw_ip'], p['name']),
            ).pack(side='right')

            preset_row = tk.Frame(card, bg=C_SURFACE)
            preset_row.pack(fill='x', pady=(4, 0))
            for pct in (0, 30, 60, 100):
                ttk.Button(
                    preset_row, text=f'{pct}%', style='Secondary.TButton', width=5,
                    command=lambda pv=pct, p=cp, v=slider_var: (
                        v.set(pv),
                        self._send_write(p['ctrl_ga'], '5.001', pv, p['target_gw_ip'], p['name']),
                    ),
                ).pack(side='left', padx=(0, 3))

            def _upd_dim(st: Dict, v=slider_var, lbl=pct_lbl):
                val = st.get('value')
                if isinstance(val, (int, float)):
                    v.set(max(0, min(100, val)))
                    if lbl:
                        lbl.configure(
                            text=f'{int(round(val))}%',
                            bg=C_OK_BG if val > 0 else '#F1F5F9',
                            fg=C_OK if val > 0 else C_TEXT_MUTED,
                        )

            self._register_updater(watch_ga, _upd_dim)

        elif kind == 'scene':
            # 快捷场景 1~6 + 自定义 1~64（自动处理 0~63 偏移）
            for sc in range(1, 7):
                ttk.Button(
                    ctrl_row, text=f'S{sc}', style='Secondary.TButton', width=3,
                    command=lambda s=sc, p=cp: self._send_write(
                        p['ctrl_ga'], p['dpt_code'] or '18.001', s, p['target_gw_ip'], p['name']
                    ),
                ).pack(side='left', padx=(0, 2))

            sc_var = tk.StringVar(value='1')
            ttk.Spinbox(ctrl_row, from_=1, to=64, textvariable=sc_var, width=3).pack(side='left', padx=(4, 2))
            learn_var = tk.BooleanVar(value=False)
            if cp['dpt_code'] == '18.001':
                ttk.Checkbutton(ctrl_row, text='存', variable=learn_var).pack(side='left', padx=2)

            def _trig_scene(p=cp, sv=sc_var, lv=learn_var):
                try:
                    num = int(sv.get())
                except ValueError:
                    messagebox.showwarning('提示', '场景号应为 1~64 的整数')
                    return
                val = {'scene': num, 'learn': lv.get()} if p['dpt_code'] == '18.001' else num
                self._send_write(p['ctrl_ga'], p['dpt_code'] or '18.001', val, p['target_gw_ip'], p['name'])

            ttk.Button(ctrl_row, text='触发', style='Primary.TButton', width=5, command=_trig_scene).pack(side='right')

        elif kind == 'blind':
            is_open_close = cp['dpt_code'] == '1.009'
            lbl_0, lbl_1 = ('开', '关') if is_open_close else ('升 ▲', '降 ▼')
            ttk.Button(
                ctrl_row, text=lbl_0, style='Primary.TButton', width=8,
                command=lambda p=cp: self._send_write(p['ctrl_ga'], p['dpt_code'] or '1.008', 0, p['target_gw_ip'], p['name']),
            ).pack(side='left', padx=(0, 4))
            ttk.Button(
                ctrl_row, text=lbl_1, style='Secondary.TButton', width=8,
                command=lambda p=cp: self._send_write(p['ctrl_ga'], p['dpt_code'] or '1.008', 1, p['target_gw_ip'], p['name']),
            ).pack(side='left', padx=(0, 4))
            ttk.Button(
                ctrl_row, text='读', style='Secondary.TButton', width=4,
                command=lambda p=cp, g=watch_ga: self._send_read(g, p['dpt_code'] or '1.008', p['target_gw_ip'], p['name']),
            ).pack(side='right')

            def _upd_bl(st: Dict, led=led_lbl, lbl=state_lbl):
                val = bool(st.get('value'))
                if led:
                    led.configure(fg=C_BRAND_BLUE if val else C_LED_ON)
                if lbl:
                    lbl.configure(text=st.get('display', ''), bg=C_TAG_BG, fg=C_TAG_FG)

            self._register_updater(watch_ga, _upd_bl)

        elif kind == 'dim_rel':
            ttk.Button(
                ctrl_row, text='暗 -', style='Secondary.TButton', width=6,
                command=lambda p=cp: self._send_write(p['ctrl_ga'], '3.007', (0, 3), p['target_gw_ip'], p['name']),
            ).pack(side='left', padx=(0, 4))
            ttk.Button(
                ctrl_row, text='停止', style='Secondary.TButton', width=6,
                command=lambda p=cp: self._send_write(p['ctrl_ga'], '3.007', (0, 0), p['target_gw_ip'], p['name']),
            ).pack(side='left', padx=(0, 4))
            ttk.Button(
                ctrl_row, text='亮 +', style='Primary.TButton', width=6,
                command=lambda p=cp: self._send_write(p['ctrl_ga'], '3.007', (1, 3), p['target_gw_ip'], p['name']),
            ).pack(side='left')

        elif kind in ('sensor', 'feedback'):
            val_lbl = tk.Label(ctrl_row, text='等待总线回报或点击读取', bg=C_SURFACE, fg=C_TEXT_SUB, font=('Microsoft YaHei UI', 9))
            val_lbl.pack(side='left')
            ttk.Button(
                ctrl_row, text='读取状态', style='Secondary.TButton', width=9,
                command=lambda p=cp, g=watch_ga: self._send_read(g, p['dpt_code'], p['target_gw_ip'], p['name']),
            ).pack(side='right')

            def _upd_ro(st: Dict, led=led_lbl, lbl=state_lbl, vl=val_lbl, k=kind):
                disp = st.get('display', '')
                vl.configure(text=f"当前值: {disp}  ({st.get('ts', '')})", fg=C_TEXT)
                if lbl:
                    lbl.configure(text=disp, bg=C_OK_BG, fg=C_OK)
                if led and k == 'feedback':
                    led.configure(fg=C_LED_ON if bool(st.get('value')) else C_LED_OFF)

            self._register_updater(watch_ga, _upd_ro)

        else:  # raw
            raw_var = tk.StringVar(value='01')
            ttk.Entry(ctrl_row, textvariable=raw_var, width=12).pack(side='left', padx=(0, 4))
            ttk.Button(
                ctrl_row, text='发Hex', style='Primary.TButton', width=7,
                command=lambda p=cp, rv=raw_var: self._send_write(p['ctrl_ga'], 'Raw', rv.get(), p['target_gw_ip'], p['name']),
            ).pack(side='left', padx=(0, 4))
            ttk.Button(
                ctrl_row, text='读', style='Secondary.TButton', width=4,
                command=lambda p=cp, g=watch_ga: self._send_read(g, 'Raw', p['target_gw_ip'], p['name']),
            ).pack(side='right')

        return card

    # ==================== 连接与命令发送 ====================

    def _extract_gw_ip(self, raw_text: str) -> str:
        t = (raw_text or '').strip()
        if not t:
            return ''
        return t.split()[0].strip()

    def _on_mode_changed(self, _e=None):
        txt = self.mode_var.get()
        if 'Routing' in txt:
            self.conn_mgr.mode = 'routing'
        elif '单一' in txt:
            self.conn_mgr.mode = 'single'
        else:
            self.conn_mgr.mode = 'auto'
        self._apply_filter_and_render(reset_page=False)

    def _on_gw_changed(self, _e=None):
        self.conn_mgr.fixed_gateway_ip = self._extract_gw_ip(self.gw_var.get())
        if self.conn_mgr.mode == 'single':
            self._apply_filter_and_render(reset_page=False)

    def _on_safe_mode_toggle(self):
        safe = self.safe_mode_var.get()
        self.conn_mgr.safe_mode = safe
        if safe:
            self.safe_badge.configure(text='🔒 写操作已锁定', bg=C_WARN_BG, fg=C_WARN)
            self.log('[KNX 控制] 已开启【安全模式 / 仅监听】，禁止下发写命令。')
        else:
            self.safe_badge.configure(text='⚡ 控制已解锁 (实时下发)', bg=C_ERR_BG, fg=C_ERR)
            self.log('[KNX 控制] 已解锁远程控制模式，请谨慎操作现场回路！')

    def _on_rate_changed(self):
        try:
            ms = int(self.rate_var.get())
        except ValueError:
            ms = 80
            self.rate_var.set('80')
        self.conn_mgr.set_rate_limit(ms)

    def _on_connect_clicked(self):
        self._on_mode_changed()
        self._on_gw_changed()
        if self.conn_mgr.mode == 'routing':
            def _t():
                ok, msg = self.conn_mgr.connect_routing()
                if not ok:
                    self.root.after(0, lambda m=msg: messagebox.showerror('组播连接失败', m))
                self._refresh_conn_badge()
            threading.Thread(target=_t, daemon=True).start()
            return

        gw_ip = self._extract_gw_ip(self.gw_var.get())
        if not gw_ip:
            messagebox.showwarning('提示', '请先在「目标网关」中选择或输入一台 KNX IP 网关地址。')
            return

        def _t2():
            ok, msg = self.conn_mgr.connect_gateway(gw_ip)
            if not ok:
                self.root.after(0, lambda m=msg: messagebox.showerror('连接失败', m))
            self._refresh_conn_badge()
        threading.Thread(target=_t2, daemon=True).start()

    def _on_disconnect_all(self):
        threading.Thread(target=lambda: (self.conn_mgr.disconnect_all(), self._refresh_conn_badge()), daemon=True).start()

    def _refresh_conn_badge(self):
        active = self.conn_mgr.active_gateways()
        def _ui():
            if active:
                self.conn_badge.configure(
                    text=f'● 已连接 ({len(active)}): {", ".join(active[:2])}{"..." if len(active) > 2 else ""}',
                    bg=C_OK_BG, fg=C_OK,
                )
            else:
                self.conn_badge.configure(text='● 未连接', bg=C_WARN_BG, fg=C_WARN)
        self.root.after(0, _ui)

    def _send_write(self, ga_str: str, dpt_code: str, value, target_gw_ip: str, ga_name: str):
        if self.conn_mgr.safe_mode:
            messagebox.showwarning('安全模式保护', '当前处于【安全模式 / 仅监听】，已拦截下发操作。\n如需远程控制，请先取消勾选顶部「安全模式」。')
            return
        self._on_gw_changed()
        def _task():
            ok, msg = self.conn_mgr.group_write(ga_str, dpt_code, value, target_gw_ip=target_gw_ip, ga_name=ga_name)
            if not ok:
                self.log(f'[KNX 下发失败] {ga_str}: {msg}')
                self.root.after(0, lambda m=msg: messagebox.showerror('下发失败', m))
            self._refresh_conn_badge()
        threading.Thread(target=_task, daemon=True).start()

    def _send_read(self, ga_str: str, dpt_code: str, target_gw_ip: str, ga_name: str):
        if not ga_str:
            return
        self._on_gw_changed()
        def _task():
            ok, msg = self.conn_mgr.group_read(ga_str, dpt_code=dpt_code, target_gw_ip=target_gw_ip, ga_name=ga_name)
            if not ok:
                self.log(f'[KNX 查询失败] {ga_str}: {msg}')
                self.root.after(0, lambda m=msg: messagebox.showerror('查询失败', m))
            self._refresh_conn_badge()
        threading.Thread(target=_task, daemon=True).start()

    def _read_current_group_states(self):
        targets = [cp for cp in self._current_filtered if (cp['fb_ga'] or cp['ctrl_ga']) and cp['kind'] != 'scene']
        if not targets:
            messagebox.showinfo('提示', '当前分组没有可读取状态的点位。')
            return
        if len(targets) > 40:
            if not messagebox.askyesno('批量查询确认', f'当前分组共有 {len(targets)} 个点位，将按 {self.conn_mgr.rate_limit_ms}ms/帧 限流队列依次查询状态（约 {len(targets) * self.conn_mgr.rate_limit_ms / 1000:.1f} 秒）。是否继续？'):
                return
        self._on_gw_changed()
        self.log(f'[KNX 控制] 开始限流查询当前分组 {len(targets)} 个点位状态...')
        def _task():
            for cp in targets:
                ga = cp['fb_ga'] or cp['ctrl_ga']
                ok, msg = self.conn_mgr.group_read(ga, dpt_code=cp['dpt_code'], target_gw_ip=cp['target_gw_ip'], ga_name=cp['name'])
                if not ok:
                    self.log(f'[KNX 查询中止] {ga}: {msg}')
                    break
            self._refresh_conn_badge()
        threading.Thread(target=_task, daemon=True).start()

    def _batch_switch_group(self, turn_on: bool):
        if self.conn_mgr.safe_mode:
            messagebox.showwarning('安全模式保护', '当前处于【安全模式 / 仅监听】，已拦截批量开关操作。')
            return
        switches = [cp for cp in self._current_filtered if cp['kind'] == 'switch' and cp['ctrl_ga']]
        if not switches:
            messagebox.showinfo('提示', '当前分组没有开关类点位。')
            return
        scenes = [cp for cp in self._current_filtered if cp['kind'] == 'scene']
        act_txt = '全开' if turn_on else '全关'
        scene_tip = (
            f"\n\n提示：本组检测到 {len(scenes)} 个场景控制地址（如 {scenes[0]['name']} {scenes[0]['ctrl_ga']}），"
            '工程中建议优先使用场景一键触发以减轻总线负载。'
            if scenes else ''
        )
        if not messagebox.askyesno(
            f'确认本组{act_txt}',
            f'确定对当前列表中的 {len(switches)} 路开关执行【{act_txt}】吗？\n'
            f'系统将通过 {self.conn_mgr.rate_limit_ms}ms/帧 限流队列依次发送以保护 9600bps KNX 总线。{scene_tip}',
        ):
            return
        self._on_gw_changed()
        val = 1 if turn_on else 0
        self.log(f'[KNX 批量控制] 开始限流{act_txt} {len(switches)} 路开关 ({self.conn_mgr.rate_limit_ms}ms/帧)...')
        def _task():
            for cp in switches:
                ok, msg = self.conn_mgr.group_write(cp['ctrl_ga'], cp['dpt_code'] or '1.001', val, target_gw_ip=cp['target_gw_ip'], ga_name=cp['name'])
                if not ok:
                    self.log(f'[KNX 批量中止] {cp["ctrl_ga"]}: {msg}')
                    break
            self._refresh_conn_badge()
        threading.Thread(target=_task, daemon=True).start()

    def _on_manual_write(self):
        ga = self.manual_ga_var.get().strip()
        dpt = self.manual_dpt_var.get().strip()
        val_raw = self.manual_val_var.get().strip()
        if not ga:
            return
        gw_ip = self._extract_gw_ip(self.gw_var.get())
        self._send_write(ga, dpt, val_raw, gw_ip, self.ga_lookup.get(ga, {}).get('name', '手动调试'))

    def _on_manual_read(self):
        ga = self.manual_ga_var.get().strip()
        dpt = self.manual_dpt_var.get().strip()
        if not ga:
            return
        gw_ip = self._extract_gw_ip(self.gw_var.get())
        self._send_read(ga, dpt, gw_ip, self.ga_lookup.get(ga, {}).get('name', '手动调试'))

    # ==================== 总线报文回调与实时状态回显 ====================

    def _handle_conn_state_bg(self, _gw_ip: str, _state: str, _detail: str):
        self._refresh_conn_badge()

    def _handle_telegram_bg(self, tg: KnxTelegram):
        # 用导入工程的 ga_lookup 反查点位名与 DPT 并解码
        info = self.ga_lookup.get(tg.dst_ga, {})
        if not tg.ga_name and info.get('name'):
            tg.ga_name = info['name']
        if not tg.dpt_code and info.get('dpt_code'):
            tg.dpt_code = info['dpt_code']

        if tg.apci == 'Read':
            if not tg.display_value:
                tg.display_value = '状态查询'
        elif not tg.display_value:
            val, disp = decode_dpt(tg.dpt_code, tg.apci_low6, tg.extra_bytes)
            tg.decoded_value = val
            tg.display_value = disp

        self.root.after(0, lambda t=tg: self._apply_telegram_ui(t))

    def _apply_telegram_ui(self, tg: KnxTelegram):
        # 1. 更新总线监听表
        self._monitor_rows.append(tg)
        if len(self._monitor_rows) > MAX_MONITOR_ROWS:
            self._monitor_rows = self._monitor_rows[-MAX_MONITOR_ROWS:]

        flt = self.mon_filter_var.get().strip().lower()
        if self._matches_monitor_filter(tg, flt):
            self._insert_monitor_row(tg)
            children = self.mon_tree.get_children()
            if len(children) > MAX_MONITOR_ROWS:
                self.mon_tree.delete(children[0])
            if not self._monitor_paused.get():
                self.mon_tree.see(self.mon_tree.get_children()[-1])

        # 2. 更新实时点位状态（处理 RX Write / RX Response，以及未配对点位的 TX 确认）
        if tg.apci in ('Write', 'Response') and tg.direction in ('RX', 'TX'):
            st = {
                'value': tg.decoded_value,
                'display': tg.display_value,
                'ts': tg.timestamp[:8],
            }
            # RX 总是权威状态；TX 仅在点位没有独立反馈地址时作为即时回显
            info = self.ga_lookup.get(tg.dst_ga, {})
            if tg.direction == 'RX' or not info.get('is_feedback'):
                self.ga_states[tg.dst_ga] = st
                for fn in self._card_updaters.get(tg.dst_ga, []):
                    try:
                        fn(st)
                    except Exception:
                        pass

    def _matches_monitor_filter(self, tg: KnxTelegram, flt: str) -> bool:
        if not flt:
            return True
        hay = f'{tg.gateway_ip} {tg.src_addr} {tg.dst_ga} {tg.ga_name} {tg.apci} {tg.display_value}'.lower()
        return flt in hay

    def _insert_monitor_row(self, tg: KnxTelegram):
        if tg.apci == 'Read':
            tag = 'read'
        elif tg.direction == 'TX':
            tag = 'tx'
        elif tg.direction == 'CON':
            tag = 'con'
        else:
            tag = 'rx'
        self.mon_tree.insert(
            '', 'end',
            values=(tg.timestamp, tg.direction, tg.gateway_ip, tg.src_addr, tg.dst_ga, tg.ga_name or '-', tg.apci, tg.display_value, tg.raw_hex),
            tags=(tag,),
        )

    def _refresh_monitor_view(self):
        for iid in self.mon_tree.get_children():
            self.mon_tree.delete(iid)
        flt = self.mon_filter_var.get().strip().lower()
        for tg in self._monitor_rows:
            if self._matches_monitor_filter(tg, flt):
                self._insert_monitor_row(tg)

    def _clear_monitor(self):
        self._monitor_rows.clear()
        for iid in self.mon_tree.get_children():
            self.mon_tree.delete(iid)

    def shutdown(self):
        """退出程序时释放所有 KNX 隧道连接"""
        self.conn_mgr.disconnect_all()
