# -*- coding: utf-8 -*-
"""通用 ETS5/ETS6 .knxproj 工程文件解析、跨项目远程控制自动适配与 Excel 点表导出模块"""

import base64
import hashlib
import io
import re
import struct
import xml.etree.ElementTree as ET
import zipfile
import zlib
from collections import Counter, defaultdict
from typing import Dict, List, Optional, Tuple

import openpyxl
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter


class KnxProjectPasswordError(ValueError):
    """当 .knxproj 受密码保护且未提供密码或密码错误时抛出"""


def _strip_ns(tag: str) -> str:
    return tag.split('}', 1)[-1] if '}' in tag else tag


def format_ga(addr_int: int, style: str = 'ThreeLevel') -> str:
    if style == 'TwoLevel':
        main = (addr_int >> 11) & 0x1F
        sub = addr_int & 0x07FF
        return f'{main}/{sub}'
    if style == 'Free':
        return str(addr_int)
    # Default ThreeLevel
    main = (addr_int >> 11) & 0x1F
    middle = (addr_int >> 8) & 0x07
    sub = addr_int & 0xFF
    return f'{main}/{middle}/{sub}'


def format_dpt(dpt_raw: str) -> Tuple[str, str]:
    if not dpt_raw:
        return '', ''
    # Handle multiple space-separated DPTs by taking the first
    first = dpt_raw.strip().split()[0]
    parts = first.split('-')
    if parts[0] == 'DPST' and len(parts) == 3:
        code = f'{int(parts[1])}.{int(parts[2]):03d}'
    elif parts[0] == 'DPT' and len(parts) == 2:
        code = f'{int(parts[1])}.x'
    else:
        code = first
    desc_map = {
        '1.001': '开关 (1bit: 0=关, 1=开)',
        '1.002': '布尔值 (1bit: 0=假, 1=真)',
        '1.008': '升降/窗帘 (1bit: 0=升, 1=降)',
        '1.009': '开合 (1bit: 0=开, 1=关)',
        '1.010': '启停 (1bit: 0=停, 1=启)',
        '1.x': '开关/1bit控制',
        '3.007': '相对调光 (4bit)',
        '3.008': '相对百叶控制 (4bit)',
        '5.001': '百分比/调光 (1Byte: 0~255映射0%~100%)',
        '5.004': '百分比整数 (1Byte: 0~255%)',
        '5.010': '计数脉冲 (1Byte: 0~255)',
        '5.x': '1Byte无符号数值',
        '9.001': '温度 (2Byte浮点, °C)',
        '9.004': '照度 (2Byte浮点, Lux)',
        '9.007': '湿度 (2Byte浮点, %)',
        '9.x': '2Byte浮点传感器',
        '17.001': '场景号 (1Byte: 0~63对应场景1~64)',
        '18.001': '场景控制 (1Byte: 0~63调用场景1~64; bit7=1为学习)',
    }
    return code, desc_map.get(code, first)


def infer_dpt_from_size(obj_size: str, hint_text: str = '', is_writable: bool = True) -> Tuple[str, str]:
    """当 GroupAddress 与 ComObject 均未写 DPT 时，根据 ObjectSize 与上下文推导 DPT"""
    sz = (obj_size or '').strip().lower()
    ht = (hint_text or '').lower()
    if not sz:
        return '', ''
    if sz in ('1 bit', '1bit', '1'):
        if any(k in ht for k in ('窗帘', '百叶', '卷帘', '遮阳', '升降', 'blind', 'shutter', 'up/down', 'updown', 'curtain')):
            return format_dpt('DPST-1-8')
        if any(k in ht for k in ('开合', '门窗', 'open/close')):
            return format_dpt('DPST-1-9')
        return format_dpt('DPST-1-1')
    if sz in ('4 bit', '4bit'):
        return format_dpt('DPST-3-7')
    if sz in ('1 byte', '1byte', '8 bit', '8bit'):
        if any(k in ht for k in ('场景', '情景', 'scene')):
            return format_dpt('DPST-18-1' if is_writable else 'DPST-17-1')
        return format_dpt('DPST-5-1')
    if sz in ('2 bytes', '2bytes', '2 byte', '16 bit'):
        if any(k in ht for k in ('照度', '亮度', 'lux')):
            return format_dpt('DPST-9-4')
        if any(k in ht for k in ('湿度', 'humid')):
            return format_dpt('DPST-9-7')
        return format_dpt('DPST-9-1')
    return '', ''


def decode_knx_serial(b64_str: str) -> str:
    if not b64_str:
        return ''
    try:
        raw = base64.b64decode(b64_str)
        hx = raw.hex().upper()
        if len(hx) == 12:
            return f'{hx[:4]}:{hx[4:]}'
        return hx
    except Exception:
        return b64_str


def fmt_time(iso_str: str) -> str:
    if not iso_str:
        return ''
    return iso_str.replace('T', ' ').split('.')[0] + ' UTC'


def _derive_ets6_zip_password(password: str) -> bytes:
    """ETS6 加密工程内部 P-XXXX.zip 使用 PBKDF2-HMAC-SHA256 派生密码"""
    dk = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), b'21.ets.knx.org', 65536, 32)
    return base64.b64encode(dk)


def _decrypt_winzip_aes_entry(zbuf: bytes, zinfo: zipfile.ZipInfo, pwd_bytes: bytes) -> Optional[bytes]:
    """
    轻量实现 WinZip AES (compression method 99) 条目解密，支持 ETS6 密码保护的 .knxproj。
    需要 cryptography 库；若密码校验失败返回 None。
    """
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError:
        return None

    # 解析 Extra 字段中的 0x9901 WinZip AES 头
    extra = zinfo.extra
    pos = 0
    aes_strength = 3  # 默认 AES-256
    real_method = 8   # 默认 Deflate
    while pos + 4 <= len(extra):
        hid, hlen = struct.unpack_from('<HH', extra, pos)
        if hid == 0x9901 and hlen >= 7:
            _ver, _vendor, aes_strength, real_method = struct.unpack_from('<HHBH', extra, pos + 4)
            break
        pos += 4 + hlen

    key_len_map = {1: 16, 2: 24, 3: 32}
    salt_len_map = {1: 8, 2: 12, 3: 16}
    key_len = key_len_map.get(aes_strength, 32)
    salt_len = salt_len_map.get(aes_strength, 16)

    # 读取本地文件头以定位加密载荷起始偏移
    lh_off = zinfo.header_offset
    if zbuf[lh_off:lh_off + 4] != b'PK\x03\x04':
        return None
    fname_len, extra_len = struct.unpack_from('<HH', zbuf, lh_off + 26)
    data_off = lh_off + 30 + fname_len + extra_len
    enc_all = zbuf[data_off:data_off + zinfo.compress_size]
    if len(enc_all) < salt_len + 2 + 10:
        return None

    salt = enc_all[:salt_len]
    pwd_ver = enc_all[salt_len:salt_len + 2]
    ciphertext = enc_all[salt_len + 2:-10]
    # Derived key material: enc_key + hmac_key + pwd_ver(2B)
    derived = hashlib.pbkdf2_hmac('sha1', pwd_bytes, salt, 1000, key_len * 2 + 2)
    enc_key = derived[:key_len]
    expected_ver = derived[key_len * 2:key_len * 2 + 2]
    if pwd_ver != expected_ver:
        return None

    # WinZip AES uses little-endian 16-byte counter starting at 1 in AES-CTR mode
    # Decrypt block by block or construct CTR with custom counter via ECB keystream
    cipher = Cipher(algorithms.AES(enc_key), modes.ECB())
    encryptor = cipher.encryptor()
    out = bytearray(len(ciphertext))
    n_blocks = (len(ciphertext) + 15) // 16
    counter_blocks = b''.join(struct.pack('<QQ', i, 0) for i in range(1, n_blocks + 1))
    keystream = encryptor.update(counter_blocks) + encryptor.finalize()
    for i in range(len(ciphertext)):
        out[i] = ciphertext[i] ^ keystream[i]
    plain = bytes(out)

    if real_method == 0:
        return plain
    if real_method == 8:
        return zlib.decompress(plain, -zlib.MAX_WBITS)
    raise ValueError(f'不支持的 WinZip AES 内部压缩方式: {real_method}')


def _read_protected_project_zip(inner_bytes: bytes, proj_prefix: str, password: Optional[str]) -> Dict[str, bytes]:
    """解密并读取 ETS5/ETS6 加密工程内部的 P-XXXX.zip"""
    if not password:
        raise KnxProjectPasswordError('该 .knxproj 项目文件设置了 ETS 密码保护，请输入项目密码。')

    pwd_candidates = [
        _derive_ets6_zip_password(password),
        password.encode('utf-8'),
    ]
    extracted: Dict[str, bytes] = {}
    with zipfile.ZipFile(io.BytesIO(inner_bytes), 'r') as iz:
        infos = [info for info in iz.infolist() if not info.is_dir()]
        if not infos:
            return {}
        uses_aes = any(info.compress_type == 99 for info in infos)
        if uses_aes:
            for pwd in pwd_candidates:
                ok_all = True
                tmp: Dict[str, bytes] = {}
                for info in infos:
                    if info.compress_type == 99:
                        data = _decrypt_winzip_aes_entry(inner_bytes, info, pwd)
                        if data is None:
                            ok_all = False
                            break
                        tmp[f'{proj_prefix}/{info.filename}'] = data
                    else:
                        try:
                            tmp[f'{proj_prefix}/{info.filename}'] = iz.read(info, pwd=pwd)
                        except Exception:
                            ok_all = False
                            break
                if ok_all:
                    return tmp
            raise KnxProjectPasswordError('项目密码错误，无法解密该 ETS 工程文件（请检查密码是否正确）。')
        else:
            for pwd in pwd_candidates:
                try:
                    tmp = {}
                    for info in infos:
                        tmp[f'{proj_prefix}/{info.filename}'] = iz.read(info, pwd=pwd)
                    return tmp
                except (RuntimeError, zipfile.BadZipFile, zlib.error):
                    continue
            raise KnxProjectPasswordError('项目密码错误，无法解密该 ETS 工程文件（请检查密码是否正确）。')
    return extracted


# === 控制/反馈自动配对辅助函数 ===

_CHANNEL_PATTERNS = [
    # 通道A / 通道 A / 回路1 / 回路 12
    re.compile(r'(?:通道|回路|支路)\s*([A-Za-z0-9]+)'),
    # A通道 / 1路 / 12回路
    re.compile(r'([A-Za-z0-9]+)\s*(?:通道|回路|路)'),
    # Channel A / CH1 / Output B / Relay 2 / Dimmer 1 / Blind A / Circuit 3
    re.compile(r'(?:channel|ch|output|out|relay|dimmer|blind|shutter|circuit)[\s._:-]*([A-Za-z0-9]+)', re.IGNORECASE),
    # Prefix "A - Switch" or "A: Status" or "1. Switch"
    re.compile(r'^([A-Z])\s*[-:/：]'),
]

_FEEDBACK_KEYWORDS = ('反馈', '状态', 'status', 'feedback', 'indication', 'state', 'return', 'actual', '回显')
_PANEL_KEYWORDS = ('中控屏', '触摸屏', '面板', '按键', '开关面板', '传感器', '感应', 'panel', 'touch', 'screen', 'keypad', 'pushbutton', 'button', 'sensor')


def _extract_channel_key(link: Dict) -> Optional[str]:
    """提取通信对象在执行器上的通道标识（优先 XML Channel 节点，其次对象文本通道号）"""
    if link.get('co_channel'):
        return str(link['co_channel']).strip().upper()
    for field in ('co_text', 'co_label', 'co_name', 'co_func'):
        txt = (link.get(field) or '').strip()
        if not txt:
            continue
        for pat in _CHANNEL_PATTERNS:
            m = pat.search(txt)
            if m:
                return f'CH:{m.group(1).upper()}'
    return None


def _is_feedback_text(text: str) -> bool:
    tl = (text or '').lower()
    return any(k in tl for k in _FEEDBACK_KEYWORDS)


def _is_panel_like(hw_name: str) -> bool:
    hl = (hw_name or '').lower()
    return any(k in hl for k in _PANEL_KEYWORDS)


def _dpt_family(dpt_code: str, obj_size: str = '') -> str:
    if dpt_code in ('1.008', '1.009'):
        return 'blind'
    if dpt_code.startswith('1.'):
        return 'switch'
    if dpt_code in ('17.001', '18.001') or dpt_code.startswith('17.') or dpt_code.startswith('18.'):
        return 'scene'
    if dpt_code.startswith('5.'):
        return 'dimmer'
    if dpt_code.startswith('3.'):
        return 'dim_rel'
    if dpt_code.startswith('9.'):
        return 'sensor'
    sz = (obj_size or '').strip().lower()
    if sz in ('1 bit', '1bit'):
        return 'switch'
    if sz in ('1 byte', '1byte'):
        return 'dimmer'
    if sz in ('4 bit', '4bit'):
        return 'dim_rel'
    if sz in ('2 bytes', '2bytes'):
        return 'sensor'
    return 'raw'


def _classify_link_direction(link: Dict, ga: Dict) -> Tuple[str, int]:
    """
    判断该通信对象绑定在执行器上是控制输入(control)还是状态反馈(feedback)。
    返回 (role, confidence_score)，其中标志位依据权重最高。
    """
    flags = link.get('flags', {})
    w = flags.get('write') == 'Enabled'
    r = flags.get('read') == 'Enabled'
    t = flags.get('transmit') == 'Enabled'

    co_hint = ' '.join(x for x in (link.get('co_label', ''), link.get('co_text', ''), link.get('co_func', '')) if x)
    ga_hint = ga.get('name', '')

    # 1. 强特征：ETS 标准标志位（不靠猜名字！）
    # 典型状态反馈对象：Write=Disabled, Transmit=Enabled (通常 Read=Enabled)
    if t and not w:
        return 'feedback', 100 if r else 90
    # 典型控制输入对象：Write=Enabled, Transmit=Disabled
    if w and not t:
        # 少数厂商给状态反馈误设了 W 且文字明确写着“反馈/Status”
        if _is_feedback_text(co_hint):
            return 'feedback', 60
        return 'control', 100

    # 2. 次特征：标志位缺失或 W/T 同时开启时，用对象功能文本与群组名辅助判断
    if _is_feedback_text(co_hint):
        return 'feedback', 75
    if _is_feedback_text(ga_hint):
        return 'feedback', 65
    return 'control', 50


def _build_line_gateways(ip_routers: List[Dict]) -> Dict[str, Dict]:
    """构建 支线(area.line) -> IP 路由器 的映射表"""
    line_map: Dict[str, Dict] = {}
    for r in ip_routers:
        lk = r.get('line_key', '')
        if not lk:
            continue
        # 优先选择有有效 IP 地址的路由器
        if lk not in line_map or (not line_map[lk].get('ip_addr') and r.get('ip_addr')):
            line_map[lk] = r
    return line_map


def _resolve_gateway_for_ga(ga: Dict, line_gateways: Dict[str, Dict], ip_routers: List[Dict]) -> Dict:
    """根据群组地址关联的执行器所在支线，自动查找对应的 IP 路由器"""
    # 统计关联设备所在支线（优先非 IP 路由器本身）
    line_votes = Counter()
    line_names: Dict[str, str] = {}
    for lk in ga.get('links', []):
        lkey = lk.get('line_key', '')
        if lkey:
            weight = 1 if lk.get('is_ip') else 3
            line_votes[lkey] += weight
            if lk.get('line_name'):
                line_names[lkey] = lk['line_name']

    if line_votes:
        best_line = line_votes.most_common(1)[0][0]
        if best_line in line_gateways:
            gw = line_gateways[best_line]
            return {
                'target_line': best_line,
                'target_line_name': gw.get('line_name') or line_names.get(best_line, ''),
                'target_gw_ip': gw.get('ip_addr', ''),
                'target_gw_phys': gw.get('phys', ''),
                'target_gw_name': gw.get('name', ''),
            }
        # 同区域回退（如 1.0 区域耦合器或同区域第一台网关）
        area_prefix = best_line.split('.')[0] + '.'
        for lkey, gw in line_gateways.items():
            if lkey.startswith(area_prefix) and gw.get('ip_addr'):
                return {
                    'target_line': best_line,
                    'target_line_name': line_names.get(best_line, ''),
                    'target_gw_ip': gw.get('ip_addr', ''),
                    'target_gw_phys': gw.get('phys', ''),
                    'target_gw_name': gw.get('name', ''),
                }

    # 全局回退到第一台有 IP 的网关
    for gw in ip_routers:
        if gw.get('ip_addr'):
            return {
                'target_line': gw.get('line_key', ''),
                'target_line_name': gw.get('line_name', ''),
                'target_gw_ip': gw.get('ip_addr', ''),
                'target_gw_phys': gw.get('phys', ''),
                'target_gw_name': gw.get('name', ''),
            }
    return {
        'target_line': '',
        'target_line_name': '',
        'target_gw_ip': '',
        'target_gw_phys': '',
        'target_gw_name': '',
    }


def _build_control_points(
    group_addresses: List[Dict],
    line_gateways: Dict[str, Dict],
    ip_routers: List[Dict],
) -> Tuple[List[Dict], Dict[str, Dict]]:
    """
    核心跨项目自动适配算法：
    1. 通过「同一执行器物理地址 + 同一通道 + 标志位(Write vs Read+Transmit)」自动配对控制地址与反馈地址。
    2. 按关联执行器支线自动分配目标 IP 网关。
    3. 未能配对的点位优雅降级为独立控制点或只读状态点，不丢失任何群组地址。
    """
    ga_by_str = {ga['addr_str']: ga for ga in group_addresses}

    # 收集 (phys, ch_key, family) 下的控制候选与反馈候选
    channel_buckets: Dict[Tuple[str, str, str], Dict[str, List[Tuple[str, Dict, int]]]] = defaultdict(
        lambda: {'control': [], 'feedback': []}
    )

    for ga in group_addresses:
        for lk in ga.get('links', []):
            if lk.get('is_ip'):
                continue
            ch_key = _extract_channel_key(lk)
            if not ch_key:
                continue
            fam = _dpt_family(ga.get('dpt_code', ''), lk.get('co_size', ''))
            if fam in ('scene', 'sensor'):
                continue
            direction, score = _classify_link_direction(lk, ga)
            # 执行器优先于中控屏/面板
            if not _is_panel_like(lk.get('hw_name', '')):
                score += 40
            channel_buckets[(lk['phys'], ch_key, fam)][direction].append((ga['addr_str'], lk, score))

    # 执行配对：按得分从高到低匹配，保证一个控制 GA 和一个反馈 GA 一对一绑定
    pair_candidates = []
    for (phys, ch_key, fam), bucket in channel_buckets.items():
        if not bucket['control'] or not bucket['feedback']:
            continue
        for c_ga, c_lk, c_sc in bucket['control']:
            for f_ga, f_lk, f_sc in bucket['feedback']:
                if c_ga == f_ga:
                    continue
                # 同一分组下的配对额外加分（降低跨区误配概率）
                same_group_bonus = 20 if ga_by_str[c_ga].get('mid_gr') == ga_by_str[f_ga].get('mid_gr') else 0
                total_score = c_sc + f_sc + same_group_bonus
                pair_candidates.append((total_score, phys, ch_key, fam, c_ga, f_ga, c_lk, f_lk))

    pair_candidates.sort(key=lambda x: x[0], reverse=True)

    paired_ctrl_to_fb: Dict[str, Tuple[str, str]] = {}  # ctrl_ga -> (fb_ga, reason)
    used_fb_gas = set()

    for _score, phys, ch_key, _fam, c_ga, f_ga, c_lk, _f_lk in pair_candidates:
        if c_ga in paired_ctrl_to_fb or f_ga in used_fb_gas:
            continue
        # 避免把已经作为反馈使用的地址再当控制地址，或把控制地址当反馈地址
        if c_ga in used_fb_gas or f_ga in paired_ctrl_to_fb:
            continue
        ch_disp = ch_key.replace('CH:', '通道')
        hw = c_lk.get('hw_name', '')
        reason = f'{phys} {hw} [{ch_disp}]'
        paired_ctrl_to_fb[c_ga] = (f_ga, reason)
        used_fb_gas.add(f_ga)

    control_points: List[Dict] = []
    ga_lookup: Dict[str, Dict] = {}

    for ga in group_addresses:
        addr_str = ga['addr_str']
        # 已被合并到某个控制卡片的反馈地址不再重复创建独立卡片
        if addr_str in used_fb_gas:
            continue

        dpt_code = ga.get('dpt_code', '')
        dpt_desc = ga.get('dpt_desc', '')
        fam = _dpt_family(dpt_code)
        role = ga.get('role', '')

        fb_ga_str = ''
        fb_addr_int = None
        paired = False
        pair_source = ''

        if addr_str in paired_ctrl_to_fb:
            fb_ga_str, pair_source = paired_ctrl_to_fb[addr_str]
            fb_obj = ga_by_str.get(fb_ga_str)
            if fb_obj:
                fb_addr_int = fb_obj['addr_int']
                paired = True

        # 确定控件渲染类型
        is_readonly = False
        if fam == 'scene':
            kind = 'scene'
        elif fam == 'sensor':
            kind = 'sensor'
            is_readonly = True
        elif fam == 'blind':
            kind = 'blind'
        elif fam == 'dimmer':
            kind = 'dimmer'
        elif fam == 'dim_rel':
            kind = 'dim_rel'
        elif fam == 'switch':
            if not paired and '反馈' in role:
                kind = 'feedback'
                is_readonly = True
            else:
                kind = 'switch'
        else:
            if not paired and '反馈' in role:
                kind = 'feedback'
                is_readonly = True
            else:
                kind = 'raw'

        gw_info = _resolve_gateway_for_ga(ga, line_gateways, ip_routers)
        links_brief = ' ; '.join(
            f"{lk['phys']} {lk['hw_name']} [{lk['co_label']}]" for lk in ga.get('links', [])[:2]
        )

        cp_id = f'cp_{addr_str}'
        cp = {
            'id': cp_id,
            'name': ga['name'] or addr_str,
            'kind': kind,
            'dpt_code': dpt_code or '-',
            'dpt_desc': dpt_desc or '',
            'dpt_inferred': ga.get('dpt_inferred', False),
            'ctrl_ga': '' if is_readonly else addr_str,
            'ctrl_addr_int': None if is_readonly else ga['addr_int'],
            'fb_ga': addr_str if is_readonly else fb_ga_str,
            'fb_addr_int': ga['addr_int'] if is_readonly else fb_addr_int,
            'paired': paired,
            'pair_source': pair_source,
            'main_gr': ga.get('main_gr', ''),
            'mid_gr': ga.get('mid_gr', ''),
            'range_path': list(ga.get('range_path', [])),
            'devices_summary': links_brief,
            'readonly': is_readonly,
            **gw_info,
        }
        control_points.append(cp)

        # 建立 GA 反查索引（供实时总线监听台解析报文）
        ga_lookup[addr_str] = {
            'name': ga['name'],
            'dpt_code': dpt_code,
            'role': role,
            'cp_id': cp_id,
            'is_feedback': is_readonly,
        }
        if paired and fb_ga_str:
            fb_obj = ga_by_str[fb_ga_str]
            ga_lookup[fb_ga_str] = {
                'name': fb_obj['name'] or f"{ga['name']} (反馈)",
                'dpt_code': fb_obj.get('dpt_code') or dpt_code,
                'role': fb_obj.get('role', '状态反馈(只读/监听)'),
                'cp_id': cp_id,
                'is_feedback': True,
            }

    return control_points, ga_lookup


def parse_knxproj(knxproj_path: str, password: Optional[str] = None) -> Dict:
    """
    通用解析任意 ETS5/ETS6 .knxproj 文件（支持未加密与密码保护工程）。
    返回结构化字典：
      project_info, ga_style, manufacturers, ip_routers, devices, group_addresses, role_counts,
      group_tree, line_gateways, control_points, ga_lookup, has_secure_gateways
    """
    with zipfile.ZipFile(knxproj_path, 'r') as z:
        names = z.namelist()
        virtual_files: Dict[str, bytes] = {}

        # Check password-protected inner zip (ETS5/6 protected project has P-XXXX.zip)
        proj_zips = [n for n in names if n.startswith('P-') and n.endswith('.zip')]
        zero_files = [n for n in names if n.startswith('P-') and n.endswith('/0.xml')]
        if not zero_files:
            if proj_zips:
                pz_name = proj_zips[0]
                proj_prefix = pz_name[:-4]
                virtual_files = _read_protected_project_zip(z.read(pz_name), proj_prefix, password)
                zero_files = [k for k in virtual_files if k.endswith('/0.xml')]
                if not zero_files:
                    raise ValueError('解密后的内部工程压缩包中未找到 0.xml，文件可能已损坏。')
            else:
                raise ValueError('未在 .knxproj 压缩包中找到 P-XXXX/0.xml，文件可能已损坏或格式不支持。')

        def read_entry(path: str) -> bytes:
            if path in virtual_files:
                return virtual_files[path]
            return z.read(path)

        all_entry_names = set(names) | set(virtual_files.keys())

        zero_path = zero_files[0]
        proj_prefix = zero_path.split('/')[0]
        proj_xml_path = f'{proj_prefix}/project.xml'

        # 1. Project info
        proj_info = {'Name': proj_prefix, 'GroupAddressStyle': 'ThreeLevel'}
        if proj_xml_path in all_entry_names:
            pxml = ET.fromstring(read_entry(proj_xml_path))
            for elem in pxml.iter():
                if _strip_ns(elem.tag) == 'ProjectInformation':
                    proj_info.update(elem.attrib)
                    break
        ga_style = proj_info.get('GroupAddressStyle', 'ThreeLevel')

        # 2. Manufacturers from knx_master.xml
        mfr_map = {}
        if 'knx_master.xml' in all_entry_names:
            mxml = ET.fromstring(read_entry('knx_master.xml'))
            for elem in mxml.iter():
                if _strip_ns(elem.tag) == 'Manufacturer' and elem.attrib.get('Id'):
                    mfr_map[elem.attrib['Id']] = elem.attrib.get('Name', elem.attrib['Id'])

        # 3. Hardware catalog across ALL M-*/Hardware.xml
        product_map = {}
        h2p_map = {}
        used_mfrs = set()
        for hw_file in [n for n in names if n.startswith('M-') and n.endswith('/Hardware.xml')]:
            m_id = hw_file.split('/')[0]
            used_mfrs.add(m_id)
            hw_xml = ET.fromstring(z.read(hw_file))
            cur_hw = {}
            for elem in hw_xml.iter():
                t = _strip_ns(elem.tag)
                if t == 'Hardware' and elem.attrib.get('Id'):
                    cur_hw = dict(elem.attrib)
                elif t == 'Product' and elem.attrib.get('Id'):
                    product_map[elem.attrib['Id']] = {
                        'mfr_id': m_id,
                        'mfr_name': mfr_map.get(m_id, m_id),
                        'hw_name': cur_hw.get('Name', ''),
                        'prod_text': elem.attrib.get('Text', ''),
                        'order_number': elem.attrib.get('OrderNumber', ''),
                        'is_ip': cur_hw.get('IsIPEnabled', 'false') == 'true',
                        'is_coupler': cur_hw.get('IsCoupler', 'false') == 'true',
                    }
                elif t == 'Hardware2Program' and elem.attrib.get('Id'):
                    for sub in elem:
                        if _strip_ns(sub.tag) == 'ApplicationProgramRef':
                            h2p_map[elem.attrib['Id']] = sub.attrib.get('RefId', '')

        # 4. ComObject + Channel metadata from M-*/M-*_A-*.xml (best-effort)
        comobj_meta: Dict[Tuple[str, str], Dict] = {}
        app_files = [n for n in names if '/M-' in n and '_A-' in n and n.endswith('.xml')]
        for af in app_files:
            app_id = af.split('/')[-1][:-4]
            try:
                axml = ET.fromstring(z.read(af))
            except Exception:
                continue

            # 4a. Walk Dynamic/Channel to map ComObjectRefId -> Channel identifier
            ref_to_channel: Dict[str, str] = {}

            def walk_channels(node, cur_ch: str = ''):
                t = _strip_ns(node.tag)
                next_ch = cur_ch
                if t == 'Channel':
                    ch_num = node.attrib.get('Number') or node.attrib.get('Name') or node.attrib.get('Text') or node.attrib.get('Id', '')
                    if ch_num:
                        next_ch = f'CH:{ch_num}'
                elif t == 'ComObjectRefRef' and cur_ch:
                    rid = node.attrib.get('RefId', '')
                    if rid and rid not in ref_to_channel:
                        ref_to_channel[rid] = cur_ch
                for child in node:
                    walk_channels(child, next_ch)

            walk_channels(axml)

            objs = {}
            for elem in axml.iter():
                t = _strip_ns(elem.tag)
                if t == 'ComObject':
                    oid = elem.attrib.get('Id', '')
                    objs[oid] = {
                        'name': elem.attrib.get('Name', ''),
                        'text': elem.attrib.get('Text', ''),
                        'func': elem.attrib.get('FunctionText', ''),
                        'dpt': elem.attrib.get('DatapointType', ''),
                        'size': elem.attrib.get('ObjectSize', ''),
                        'num': elem.attrib.get('Number', ''),
                        'read': elem.attrib.get('ReadFlag', ''),
                        'write': elem.attrib.get('WriteFlag', ''),
                        'transmit': elem.attrib.get('TransmitFlag', ''),
                        'update': elem.attrib.get('UpdateFlag', ''),
                        'comm': elem.attrib.get('CommunicationFlag', ''),
                        'channel': '',
                    }
                elif t == 'ComObjectRef':
                    rid = elem.attrib.get('Id', '')
                    base = dict(objs.get(elem.attrib.get('RefId', ''), {}))
                    for k_xml, k_d in [
                        ('Name', 'name'), ('Text', 'text'), ('FunctionText', 'func'),
                        ('DatapointType', 'dpt'), ('ObjectSize', 'size'),
                        ('ReadFlag', 'read'), ('WriteFlag', 'write'),
                        ('TransmitFlag', 'transmit'), ('UpdateFlag', 'update'),
                        ('CommunicationFlag', 'comm'),
                    ]:
                        if elem.attrib.get(k_xml):
                            base[k_d] = elem.attrib[k_xml]
                    if rid in ref_to_channel:
                        base['channel'] = ref_to_channel[rid]
                    suffix = rid[len(app_id) + 1:] if rid.startswith(app_id + '_') else rid
                    comobj_meta[(app_id, suffix)] = base
                    comobj_meta[(app_id, rid)] = base

        # 5. Parse 0.xml
        zero_xml = ET.fromstring(read_entry(zero_path))

        # 5a. GroupAddresses + Dynamic GroupRange Tree (supports ThreeLevel / TwoLevel / Free)
        group_addresses = []
        ga_by_id = {}
        group_tree = []
        gr_seq = [0]

        def walk_ga(elem, main_gr='', mid_gr='', depth=0, range_path=None, parent_nodes=None):
            if range_path is None:
                range_path = []
            if parent_nodes is None:
                parent_nodes = group_tree
            for child in elem:
                t = _strip_ns(child.tag)
                if t == 'GroupRange':
                    raw_name = child.attrib.get('Name', '') or '未命名分组'
                    rs = int(child.attrib.get('RangeStart', '0'))
                    re_val = int(child.attrib.get('RangeEnd', '0'))
                    gr_seq[0] += 1
                    gr_id = child.attrib.get('Id') or f'gr_{gr_seq[0]}'

                    if ga_style == 'ThreeLevel':
                        m_num = (rs >> 11) & 0x1F
                        mid_num = (rs >> 8) & 0x07
                        if depth == 0:
                            disp = f'{m_num} - {raw_name}'
                            next_main, next_mid = disp, ''
                        elif depth == 1:
                            disp = f'{m_num}/{mid_num} - {raw_name}'
                            next_main, next_mid = main_gr, disp
                        else:
                            disp = raw_name
                            next_main, next_mid = main_gr, f'{mid_gr} / {raw_name}' if mid_gr else raw_name
                    elif ga_style == 'TwoLevel':
                        m_num = (rs >> 11) & 0x1F
                        if depth == 0:
                            disp = f'{m_num} - {raw_name}'
                            next_main, next_mid = disp, ''
                        else:
                            disp = raw_name
                            next_main, next_mid = main_gr, raw_name
                    else:  # Free
                        disp = raw_name
                        if depth == 0:
                            next_main, next_mid = disp, ''
                        else:
                            next_main, next_mid = main_gr, disp

                    node = {
                        'id': gr_id,
                        'name': disp,
                        'raw_name': raw_name,
                        'level': depth,
                        'range_start': rs,
                        'range_end': re_val,
                        'ga_addrs': [],
                        'children': [],
                    }
                    parent_nodes.append(node)
                    walk_ga(child, next_main, next_mid, depth + 1, range_path + [gr_id], node['children'])
                elif t == 'GroupAddress':
                    ga_id = child.attrib.get('Id', '')
                    short_id = ga_id.split('_')[-1] if '_' in ga_id else ga_id
                    addr_int = int(child.attrib.get('Address', '0'))
                    addr_str = format_ga(addr_int, ga_style)
                    dpt_raw = child.attrib.get('DatapointType', '')
                    dpt_code, dpt_desc = format_dpt(dpt_raw)
                    ga = {
                        'id': ga_id,
                        'short_id': short_id,
                        'addr_int': addr_int,
                        'addr_str': addr_str,
                        'main_gr': main_gr,
                        'mid_gr': mid_gr,
                        'range_path': list(range_path),
                        'name': child.attrib.get('Name', ''),
                        'desc': child.attrib.get('Description', ''),
                        'comment': child.attrib.get('Comment', ''),
                        'dpt_raw': dpt_raw,
                        'dpt_code': dpt_code,
                        'dpt_desc': dpt_desc,
                        'dpt_inferred': False,
                        'links': [],
                    }
                    group_addresses.append(ga)
                    ga_by_id[short_id] = ga
                    ga_by_id[ga_id] = ga
                else:
                    walk_ga(child, main_gr, mid_gr, depth, range_path, parent_nodes)

        for elem in zero_xml.iter():
            if _strip_ns(elem.tag) == 'GroupAddresses':
                walk_ga(elem)
                break

        # 5b. Topology, Devices, IP Routers/Interfaces
        all_devices = []
        ip_routers = []

        for area in zero_xml.iter():
            if _strip_ns(area.tag) == 'Area':
                a_addr = area.attrib.get('Address', '')
                a_name = area.attrib.get('Name', '') or f'区域{a_addr}'
                for line in area:
                    if _strip_ns(line.tag) == 'Line':
                        l_addr = line.attrib.get('Address', '')
                        l_name = line.attrib.get('Name', '') or f'支线{l_addr}'
                        line_key = f'{a_addr}.{l_addr}'
                        for dev in line.iter():
                            if _strip_ns(dev.tag) == 'DeviceInstance':
                                d_addr = dev.attrib.get('Address', '')
                                phys_addr = f'{a_addr}.{l_addr}.{d_addr}'
                                d_name = dev.attrib.get('Name', '')
                                prod_id = dev.attrib.get('ProductRefId', '')
                                h2p_id = dev.attrib.get('Hardware2ProgramRefId', '')
                                app_id = h2p_map.get(h2p_id, '')
                                pinfo = product_map.get(prod_id, {})
                                order_no = pinfo.get('order_number', '')
                                hw_name = pinfo.get('hw_name') or pinfo.get('prod_text') or prod_id
                                downloaded = dev.attrib.get('ApplicationProgramLoaded', 'false') == 'true'
                                last_dl = fmt_time(dev.attrib.get('LastDownload', ''))
                                serial_hex = decode_knx_serial(dev.attrib.get('SerialNumber', ''))

                                ip_cfg = {}
                                add_addrs = []
                                sec_cfg = {}
                                raw_coirs = []

                                for sub in dev:
                                    st = _strip_ns(sub.tag)
                                    if st == 'IPConfig':
                                        ip_cfg = dict(sub.attrib)
                                    elif st == 'AdditionalAddresses':
                                        for a in sub:
                                            if _strip_ns(a.tag) == 'Address':
                                                add_addrs.append(f"{a_addr}.{l_addr}.{a.attrib.get('Address', '')}")
                                    elif st == 'Security':
                                        sec_cfg = dict(sub.attrib)
                                    elif st == 'ComObjectInstanceRefs':
                                        for coir in sub:
                                            if _strip_ns(coir.tag) == 'ComObjectInstanceRef':
                                                raw_coirs.append(coir)

                                is_ip = pinfo.get('is_ip', False) or bool(ip_cfg)

                                for coir in raw_coirs:
                                    links_str = coir.attrib.get('Links', '').strip()
                                    if not links_str:
                                        continue
                                    co_ref = coir.attrib.get('RefId', '')
                                    co_desc = coir.attrib.get('Description', '')
                                    meta = comobj_meta.get((app_id, co_ref), {})
                                    co_text = coir.attrib.get('Text', '') or meta.get('text', '')
                                    co_func = coir.attrib.get('FunctionText', '') or meta.get('func', '')
                                    co_name = meta.get('name', '')
                                    co_label = co_desc or co_func or co_text or co_ref
                                    co_dpt = coir.attrib.get('DatapointType', '') or meta.get('dpt', '')
                                    co_size = meta.get('size', '')
                                    co_channel = coir.attrib.get('ChannelId', '') or meta.get('channel', '')
                                    flags = {
                                        'read': coir.attrib.get('ReadFlag') or meta.get('read', ''),
                                        'write': coir.attrib.get('WriteFlag') or meta.get('write', ''),
                                        'transmit': coir.attrib.get('TransmitFlag') or meta.get('transmit', ''),
                                        'update': coir.attrib.get('UpdateFlag') or meta.get('update', ''),
                                        'comm': coir.attrib.get('CommunicationFlag') or meta.get('comm', ''),
                                    }
                                    for ga_ref in links_str.split():
                                        ga = ga_by_id.get(ga_ref)
                                        if ga:
                                            if (not ga['dpt_code'] or ga['dpt_code'].endswith('.x')) and co_dpt:
                                                c, d = format_dpt(co_dpt)
                                                if c and (not ga['dpt_code'] or not c.endswith('.x')):
                                                    ga['dpt_code'] = c
                                                    ga['dpt_desc'] = d
                                            ga['links'].append({
                                                'phys': phys_addr,
                                                'line_key': line_key,
                                                'line_name': l_name,
                                                'hw_name': hw_name,
                                                'co_ref': co_ref,
                                                'co_label': co_label,
                                                'co_text': co_text,
                                                'co_func': co_func,
                                                'co_name': co_name,
                                                'co_size': co_size,
                                                'co_channel': co_channel,
                                                'flags': flags,
                                                'is_ip': is_ip,
                                            })

                                dev_rec = {
                                    'area': f'{a_addr} - {a_name}',
                                    'area_num': int(a_addr) if a_addr.isdigit() else 999,
                                    'line_num': int(l_addr) if l_addr.isdigit() else 999,
                                    'dev_num': int(d_addr) if d_addr.isdigit() else 999,
                                    'line_key': line_key,
                                    'line': f'{a_addr}.{l_addr} - {l_name}',
                                    'line_name': l_name,
                                    'phys': phys_addr,
                                    'name': d_name or f'{l_name}-{hw_name}',
                                    'raw_name': d_name,
                                    'hw_name': hw_name,
                                    'order_no': order_no,
                                    'mfr_name': pinfo.get('mfr_name', ''),
                                    'is_ip': is_ip,
                                    'ip_assign': ip_cfg.get('Assign', 'Auto' if is_ip else ''),
                                    'ip_addr': ip_cfg.get('IPAddress', ''),
                                    'subnet': ip_cfg.get('SubnetMask', ''),
                                    'gateway': ip_cfg.get('DefaultGateway', ''),
                                    'mac': ip_cfg.get('MACAddress', ''),
                                    'tunnel_addrs': ', '.join(add_addrs),
                                    'serial': serial_hex,
                                    'downloaded': downloaded,
                                    'last_dl': last_dl,
                                    'has_secure': bool(sec_cfg.get('LoadedIPRoutingKey') or sec_cfg.get('DeviceAuthenticationCode')),
                                }
                                all_devices.append(dev_rec)
                                if is_ip:
                                    ip_routers.append(dev_rec)

        ip_routers.sort(key=lambda x: (x['area_num'], x['line_num'], x['dev_num']))
        all_devices.sort(key=lambda x: (x['area_num'], x['line_num'], x['dev_num']))
        group_addresses.sort(key=lambda x: x['addr_int'])

        # 5c. DPT ObjectSize 回溯推导（解决 DPT 留空问题）+ 角色分类
        role_counts = defaultdict(int)
        for ga in group_addresses:
            if not ga['dpt_code'] or ga['dpt_code'].endswith('.x'):
                # 优先用非 IP 设备的 ObjectSize 推导
                for lk in ga['links']:
                    sz = lk.get('co_size', '')
                    if sz:
                        hint = f"{ga['name']} {lk.get('co_label', '')} {lk.get('co_text', '')} {lk.get('co_func', '')}"
                        is_w = lk.get('flags', {}).get('write') != 'Disabled'
                        c, d = infer_dpt_from_size(sz, hint, is_writable=is_w)
                        if c:
                            ga['dpt_code'] = c
                            ga['dpt_desc'] = d
                            ga['dpt_inferred'] = True
                            break

            name = ga['name']
            # 基于标志位与关键词综合判定角色
            non_ip_links = [lk for lk in ga['links'] if not lk.get('is_ip')]
            flag_fb = (
                bool(non_ip_links)
                and any(
                    lk.get('flags', {}).get('transmit') == 'Enabled'
                    and lk.get('flags', {}).get('write') != 'Enabled'
                    and not _is_panel_like(lk.get('hw_name', ''))
                    for lk in non_ip_links
                )
                and not any(
                    lk.get('flags', {}).get('write') == 'Enabled'
                    and lk.get('flags', {}).get('transmit') != 'Enabled'
                    and not _is_panel_like(lk.get('hw_name', ''))
                    for lk in non_ip_links
                )
            )

            if ga['dpt_code'] in ('18.001', '17.001'):
                ga['role'] = '场景控制'
            elif flag_fb or _is_feedback_text(name) or any(_is_feedback_text(lk['co_label']) for lk in non_ip_links):
                ga['role'] = '状态反馈(只读/监听)'
            elif ga['dpt_code'] in ('5.001', '3.007'):
                ga['role'] = '调光控制'
            elif ga['dpt_code'] in ('1.008', '1.009'):
                ga['role'] = '窗帘/开合控制'
            elif ga['dpt_code'].startswith('9.'):
                ga['role'] = '传感器数值(只读)'
            else:
                ga['role'] = '开关/控制(下发)'
            role_counts[ga['role']] += 1

        # 6. 构建多网关路由表与控制面板点位（控制/反馈自动配对）
        line_gateways = _build_line_gateways(ip_routers)
        control_points, ga_lookup = _build_control_points(group_addresses, line_gateways, ip_routers)
        has_secure_gateways = any(r.get('has_secure') for r in ip_routers)

        return {
            'project_info': proj_info,
            'ga_style': ga_style,
            'manufacturers': [f'{m} ({mfr_map.get(m, m)})' for m in sorted(used_mfrs)],
            'ip_routers': ip_routers,
            'devices': all_devices,
            'group_addresses': group_addresses,
            'role_counts': dict(role_counts),
            # 远程控制自动适配扩展字段
            'group_tree': group_tree,
            'line_gateways': line_gateways,
            'control_points': control_points,
            'ga_lookup': ga_lookup,
            'has_secure_gateways': has_secure_gateways,
        }


def export_knxproj_to_excel(parsed: Dict, out_xlsx: str) -> str:
    """将 parse_knxproj 的结果导出为带样式的多页签 Excel 工作簿"""
    wb = openpyxl.Workbook()

    font_title = Font(name='Microsoft YaHei', size=14, bold=True, color='FFFFFF')
    font_header = Font(name='Microsoft YaHei', size=10, bold=True, color='FFFFFF')
    font_body = Font(name='Microsoft YaHei', size=10, color='1F2937')
    font_bold = Font(name='Microsoft YaHei', size=10, bold=True, color='1F2937')
    font_warn = Font(name='Microsoft YaHei', size=10, bold=True, color='B45309')
    font_ok = Font(name='Microsoft YaHei', size=10, bold=True, color='047857')

    fill_title = PatternFill('solid', fgColor='1E3A5F')
    fill_header = PatternFill('solid', fgColor='2563EB')
    fill_zebra = PatternFill('solid', fgColor='F8FAFC')
    fill_warn = PatternFill('solid', fgColor='FEF3C7')
    fill_ok = PatternFill('solid', fgColor='D1FAE5')
    fill_scene = PatternFill('solid', fgColor='EDE9FE')
    fill_fb = PatternFill('solid', fgColor='E0F2FE')

    thin = Side(style='thin', color='CBD5E1')
    border_all = Border(left=thin, right=thin, top=thin, bottom=thin)
    align_center = Alignment(horizontal='center', vertical='center', wrap_text=True)
    align_left = Alignment(horizontal='left', vertical='center', wrap_text=True)

    def style_table(ws, headers, rows, col_widths):
        ws.append(headers)
        for ci in range(1, len(headers) + 1):
            c = ws.cell(row=1, column=ci)
            c.font = font_header
            c.fill = fill_header
            c.alignment = align_center
            c.border = border_all
        ws.row_dimensions[1].height = 28
        for ri, row in enumerate(rows, start=2):
            ws.append(row)
            ws.row_dimensions[ri].height = 22
            for ci in range(1, len(headers) + 1):
                c = ws.cell(row=ri, column=ci)
                c.font = font_body
                c.border = border_all
                if ri % 2 == 1:
                    c.fill = fill_zebra
                c.alignment = align_left
        for i, w in enumerate(col_widths, start=1):
            ws.column_dimensions[get_column_letter(i)].width = w
        ws.freeze_panes = 'A2'
        ws.auto_filter.ref = f'A1:{get_column_letter(len(headers))}{max(2, len(rows) + 1)}'

    pinfo = parsed['project_info']
    ip_routers = parsed['ip_routers']
    all_devices = parsed['devices']
    gas = parsed['group_addresses']
    rc = parsed['role_counts']

    # Sheet 1: 项目概览
    ws0 = wb.active
    ws0.title = '项目概览'
    ws0.merge_cells('A1:D1')
    ws0['A1'] = f"{pinfo.get('Name', 'KNX项目')} — 智能照明 KNX 点表与网关配置总览"
    ws0['A1'].font = font_title
    ws0['A1'].fill = fill_title
    ws0['A1'].alignment = align_center
    ws0.row_dimensions[1].height = 34

    overview = [
        ('项目名称', pinfo.get('Name', ''), '群组地址格式', parsed['ga_style']),
        ('最后修改时间', fmt_time(pinfo.get('LastModified', '')), '涉及设备厂商', ', '.join(parsed['manufacturers']) or '-'),
        ('KNX IP 网关数量', f'{len(ip_routers)} 台', 'KNX 总设备数量', f'{len(all_devices)} 台'),
        ('群组地址总数', f'{len(gas)} 个', '点位类型统计', ', '.join(f'{k}:{v}' for k, v in rc.items())),
        ('KNXnet/IP 默认端口', 'UDP 3671', '默认组播地址', '224.0.23.12'),
    ]
    for idx, (k1, v1, k2, v2) in enumerate(overview, start=3):
        ws0.cell(row=idx, column=1, value=k1).font = font_bold
        ws0.cell(row=idx, column=2, value=v1).font = font_body
        ws0.cell(row=idx, column=3, value=k2).font = font_bold
        ws0.cell(row=idx, column=4, value=v2).font = font_body
        ws0.row_dimensions[idx].height = 24
        for col in range(1, 5):
            cell = ws0.cell(row=idx, column=col)
            cell.border = border_all
            cell.alignment = align_left
            if col in (1, 3):
                cell.fill = PatternFill('solid', fgColor='EFF6FF')
    for col, w in enumerate([20, 38, 20, 42], start=1):
        ws0.column_dimensions[get_column_letter(col)].width = w

    # Sheet 2: KNX_IP网关配置
    ws1 = wb.create_sheet('KNX_IP网关配置')
    gw_headers = [
        '序号', '所属区域', '楼层/支线', '物理地址', '隧道附加地址', '设备名称',
        '型号/订货号', 'IP分配方式', 'IP地址', '子网掩码', '默认网关',
        '通信端口', 'MAC地址', '序列号(Hex)', '安全加密', 'ETS下载状态', '最后下载时间'
    ]
    gw_rows = []
    for idx, r in enumerate(ip_routers, start=1):
        gw_rows.append([
            idx, r['area'], r['line_name'], r['phys'], r['tunnel_addrs'] or '-', r['name'],
            f"{r['hw_name']} ({r['order_no']})", r['ip_assign'], r['ip_addr'] or '-',
            r['subnet'] or '-', r['gateway'] or '-', 'UDP 3671', r['mac'] or '-',
            r['serial'] or '-', '已启用' if r['has_secure'] else '未启用',
            '已下载' if r['downloaded'] else '未下载', r['last_dl'] or '-'
        ])
    style_table(ws1, gw_headers, gw_rows, [6, 14, 14, 10, 14, 18, 26, 11, 15, 15, 15, 11, 18, 16, 10, 12, 22])
    for ri in range(2, len(gw_rows) + 2):
        for ci in (1, 4, 8, 9, 10, 11, 12, 13, 15, 16):
            ws1.cell(row=ri, column=ci).alignment = align_center
        dc = ws1.cell(row=ri, column=16)
        if dc.value == '未下载':
            dc.fill = fill_warn
            dc.font = font_warn
        else:
            dc.fill = fill_ok
            dc.font = font_ok

    # Sheet 3: 群组地址表(点表)
    ws2 = wb.create_sheet('群组地址表(点表)')
    ga_headers = [
        '序号', '主群组', '中间群组', '群组地址', '十进制地址',
        '点位名称', '点位类型', 'DPT编码', 'DPT说明与取值',
        '关联支线', '关联设备及通信对象', '备注/描述'
    ]
    ga_rows = []
    for idx, ga in enumerate(gas, start=1):
        lines = sorted(set(lk['line_name'] for lk in ga['links']))
        links = [f"{lk['phys']} {lk['hw_name']} [{lk['co_label']}]" for lk in ga['links']]
        ga_rows.append([
            idx, ga['main_gr'], ga['mid_gr'], ga['addr_str'], ga['addr_int'],
            ga['name'], ga['role'], ga['dpt_code'] or '-', ga['dpt_desc'] or '-',
            ', '.join(lines) if lines else '未绑定',
            ' ; '.join(links) if links else '未绑定',
            ' '.join(x for x in (ga['desc'], ga['comment']) if x)
        ])
    style_table(ws2, ga_headers, ga_rows, [6, 14, 16, 11, 11, 28, 18, 10, 32, 16, 56, 20])
    for ri in range(2, len(ga_rows) + 2):
        for ci in (1, 4, 5, 7, 8):
            ws2.cell(row=ri, column=ci).alignment = align_center
        ws2.cell(row=ri, column=4).font = font_bold
        rcell = ws2.cell(row=ri, column=7)
        if rcell.value == '场景控制':
            rcell.fill = fill_scene
        elif '反馈' in str(rcell.value):
            rcell.fill = fill_fb

    # Sheet 4: 拓扑设备清单
    ws3 = wb.create_sheet('拓扑设备清单')
    dev_headers = [
        '序号', '所属区域', '所属支线', '物理地址', '设备名称',
        '型号', '订货号', 'IP地址', 'MAC地址', 'ETS下载状态', '最后下载时间'
    ]
    dev_rows = []
    for idx, d in enumerate(all_devices, start=1):
        dev_rows.append([
            idx, d['area'], d['line'], d['phys'], d['raw_name'] or '-',
            d['hw_name'], d['order_no'], d['ip_addr'] or '-', d['mac'] or '-',
            '已下载' if d['downloaded'] else '未下载', d['last_dl'] or '-'
        ])
    style_table(ws3, dev_headers, dev_rows, [6, 14, 18, 10, 18, 26, 16, 15, 18, 12, 22])
    for ri in range(2, len(dev_rows) + 2):
        for ci in (1, 4, 7, 8, 9, 10):
            ws3.cell(row=ri, column=ci).alignment = align_center

    wb.save(out_xlsx)
    return out_xlsx


def load_gateways_from_excel(xlsx_path: str) -> List[Dict]:
    """从已导出的 Excel (KNX_IP网关配置 Sheet) 加载网关清单用于批量巡检"""
    wb = openpyxl.load_workbook(xlsx_path, read_only=True, data_only=True)
    ws = wb['KNX_IP网关配置'] if 'KNX_IP网关配置' in wb.sheetnames else wb.active
    rows = list(ws.iter_rows(values_only=True))
    wb.close()
    if not rows:
        return []
    header = [str(c or '').strip() for c in rows[0]]

    def find_col(keywords):
        for kw in keywords:
            for i, h in enumerate(header):
                if kw in h:
                    return i
        return -1

    idx_ip = find_col(['IP地址', 'IP'])
    idx_line = find_col(['楼层', '支线'])
    idx_phys = find_col(['物理地址'])
    idx_name = find_col(['设备名称', '名称'])
    idx_mac = find_col(['MAC'])
    idx_dl = find_col(['下载状态'])

    res = []
    for r in rows[1:]:
        if idx_ip < 0 or idx_ip >= len(r):
            continue
        ip = str(r[idx_ip] or '').strip()
        if not ip or ip == '-' or '.' not in ip:
            continue
        res.append({
            'line_name': str(r[idx_line] or '-') if 0 <= idx_line < len(r) else '-',
            'phys': str(r[idx_phys] or '-') if 0 <= idx_phys < len(r) else '-',
            'name': str(r[idx_name] or '-') if 0 <= idx_name < len(r) else '-',
            'ip_addr': ip,
            'mac': str(r[idx_mac] or '-') if 0 <= idx_mac < len(r) else '-',
            'downloaded': (str(r[idx_dl] or '') == '已下载') if 0 <= idx_dl < len(r) else True,
        })
    return res
