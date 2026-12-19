# -*- coding: utf-8 -*-
"""
轻量级纯标准库 KNXnet/IP 客户端引擎 (Tunneling / Routing) + DPT 编解码器
特性：
- 完整支持 KNXnet/IP Tunneling（按需建连、单网关单隧道长连接复用、45s 心跳保活、断线重连、退出清理）
- 支持 KNXnet/IP Routing 组播模式 (224.0.23.12:3671)
- 内置 9600 bps KNX TP 总线速率保护发送队列（默认 80ms/帧，可配置 50~200ms）
- 内置安全模式 / 仅监听模式底层写入拦截，防止现场巡检误触关键回路
- 完整 DPT 编解码：1.001 / 1.008 / 1.009 / 3.007 / 5.001 / 9.xxx / 17.001 / 18.001 及 Raw Hex
"""

import queue
import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple

from knx_discovery import format_knx_addr
from knx_project_parser import format_ga

# KNXnet/IP Service Types
SVC_CONNECT_REQ = 0x0205
SVC_CONNECT_RES = 0x0206
SVC_CONNSTATE_REQ = 0x0207
SVC_CONNSTATE_RES = 0x0208
SVC_DISCONNECT_REQ = 0x0209
SVC_DISCONNECT_RES = 0x020A
SVC_TUNNELING_REQ = 0x0420
SVC_TUNNELING_ACK = 0x0421
SVC_ROUTING_IND = 0x0530

# cEMI Message Codes
CEMI_L_DATA_REQ = 0x11
CEMI_L_DATA_IND = 0x29
CEMI_L_DATA_CON = 0x2E

# APCI 4-bit codes
APCI_READ = 0x00
APCI_RESPONSE = 0x01
APCI_WRITE = 0x02

KNX_MCAST_ADDR = '224.0.23.12'
KNX_DEFAULT_PORT = 3671


def parse_ga_str(ga_str: str) -> int:
    """将三级(0/0/1)、二级(0/1)或自由格式(1)群组地址转换为 16 位整数"""
    s = ga_str.strip()
    if '/' in s:
        parts = s.split('/')
        if len(parts) == 3:
            main, mid, sub = int(parts[0]), int(parts[1]), int(parts[2])
            if not (0 <= main <= 31 and 0 <= mid <= 7 and 0 <= sub <= 255):
                raise ValueError(f'非法三级群组地址: {ga_str}')
            return (main << 11) | (mid << 8) | sub
        if len(parts) == 2:
            main, sub = int(parts[0]), int(parts[1])
            if not (0 <= main <= 31 and 0 <= sub <= 2047):
                raise ValueError(f'非法二级群组地址: {ga_str}')
            return (main << 11) | sub
        raise ValueError(f'无法解析的群组地址格式: {ga_str}')
    val = int(s)
    if not (0 <= val <= 65535):
        raise ValueError(f'自由格式群组地址超出范围(0~65535): {ga_str}')
    return val


def parse_phys_str(phys_str: str) -> int:
    parts = phys_str.strip().split('.')
    if len(parts) != 3:
        return 0
    a, l, d = int(parts[0]), int(parts[1]), int(parts[2])
    return ((a & 0x0F) << 12) | ((l & 0x0F) << 8) | (d & 0xFF)


def resolve_local_ip(target_ip: str, preferred_ip: Optional[str] = None) -> str:
    """确定发往 target_ip 的真实本地源 IP（避免 HPAI 填 0.0.0.0 导致部分网关拒收）"""
    if preferred_ip and preferred_ip != '0.0.0.0':
        return preferred_ip
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((target_ip, KNX_DEFAULT_PORT))
        return s.getsockname()[0]
    except Exception:
        return '0.0.0.0'
    finally:
        s.close()


# ==================== DPT 编解码 ====================

def encode_dpt(dpt_code: str, value: Any) -> Tuple[int, bytes, str]:
    """
    将业务值编码为 KNX APCI 载荷。
    返回: (apci_low6, extra_bytes, display_text)
    - 短帧(<=6bit): extra_bytes 为 b''，值在 apci_low6
    - 长帧(>=1Byte): apci_low6 为 0，值在 extra_bytes
    """
    code = (dpt_code or '').strip()

    # 1.xxx (1-bit)
    if code in ('1.001', '1.002', '1.008', '1.009', '1.010', '1.x') or code.startswith('1.'):
        bit = 1 if bool(int(value) if isinstance(value, str) and value.isdigit() else value) else 0
        if code == '1.008':
            disp = '降 (1)' if bit else '升 (0)'
        elif code == '1.009':
            disp = '关 (1)' if bit else '开 (0)'
        else:
            disp = '开 (1)' if bit else '关 (0)'
        return bit, b'', disp

    # 3.007 / 3.008 (4-bit control: bit3=direction, bits0..2=step)
    if code.startswith('3.'):
        if isinstance(value, tuple):
            direction, step = int(bool(value[0])), max(0, min(7, int(value[1])))
            raw4 = (direction << 3) | step
        else:
            raw4 = int(value) & 0x0F
        return raw4, b'', f'0x{raw4:X}'

    # 5.001 (百分比 0~100% -> 0~255)
    if code == '5.001':
        pct = max(0.0, min(100.0, float(value)))
        raw = int(round(pct * 255.0 / 100.0))
        return 0, bytes([raw]), f'{int(round(pct))}% ({raw})'

    # 5.004 / 5.010 / 5.x (1-byte unsigned 0~255)
    if code.startswith('5.'):
        raw = max(0, min(255, int(value)))
        return 0, bytes([raw]), str(raw)

    # 17.001 (场景号: UI 1~64 -> 报文 0~63)
    if code == '17.001':
        scene_no = max(1, min(64, int(value)))
        raw = scene_no - 1
        return 0, bytes([raw]), f'场景 {scene_no} (0x{raw:02X})'

    # 18.001 (场景控制: UI 1~64 + learn -> bit7 | (scene-1))
    if code == '18.001':
        learn = False
        if isinstance(value, dict):
            scene_no = int(value.get('scene', 1))
            learn = bool(value.get('learn', False))
        elif isinstance(value, tuple):
            scene_no = int(value[0])
            learn = bool(value[1])
        else:
            scene_no = int(value)
        scene_no = max(1, min(64, scene_no))
        raw = (0x80 if learn else 0x00) | (scene_no - 1)
        act = '学习场景' if learn else '调用场景'
        return 0, bytes([raw]), f'{act} {scene_no} (0x{raw:02X})'

    # 9.xxx (KNX 2-byte float)
    if code.startswith('9.'):
        v = float(value)
        scaled = v * 100.0
        exp = 0
        while (scaled < -2048.0 or scaled > 2047.0) and exp < 15:
            scaled /= 2.0
            exp += 1
        mant = int(round(scaled))
        mant = max(-2048, min(2047, mant))
        sign = 1 if mant < 0 else 0
        if sign:
            mant_bits = (mant + 2048) & 0x07FF
        else:
            mant_bits = mant & 0x07FF
        raw16 = (sign << 15) | (exp << 11) | mant_bits
        unit = '°C' if code == '9.001' else ('Lux' if code == '9.004' else ('%' if code == '9.007' else ''))
        return 0, struct.pack('!H', raw16), f'{v:.1f}{(" " + unit) if unit else ""}'

    # Raw Hex 兜底
    if isinstance(value, (bytes, bytearray)):
        raw_b = bytes(value)
    else:
        hex_str = str(value).strip().replace(' ', '').replace('0x', '').replace('0X', '')
        if not hex_str:
            return 0, b'', '0x00'
        if len(hex_str) % 2 == 1:
            hex_str = '0' + hex_str
        raw_b = bytes.fromhex(hex_str)
    if len(raw_b) == 1 and raw_b[0] <= 0x3F and code == 'raw_short':
        return raw_b[0], b'', f'0x{raw_b[0]:02X}'
    return 0, raw_b, raw_b.hex(' ').upper()


def decode_dpt(dpt_code: str, apci_low6: int, extra_bytes: bytes) -> Tuple[Any, str]:
    """
    将收到的 KNX APCI 载荷按 DPT 解码。
    返回: (parsed_value, human_display_text)
    """
    code = (dpt_code or '').strip()
    is_short = len(extra_bytes) == 0

    if code in ('1.001', '1.002', '1.008', '1.009', '1.010', '1.x') or code.startswith('1.'):
        bit = (apci_low6 & 0x01) if is_short else (extra_bytes[0] & 0x01)
        if code == '1.008':
            return bool(bit), ('降 (1)' if bit else '升 (0)')
        if code == '1.009':
            return bool(bit), ('关 (1)' if bit else '开 (0)')
        return bool(bit), ('开 (1)' if bit else '关 (0)')

    if code.startswith('3.'):
        raw4 = (apci_low6 & 0x0F) if is_short else (extra_bytes[0] & 0x0F)
        direction = (raw4 >> 3) & 0x01
        step = raw4 & 0x07
        if step == 0:
            return (direction, 0), '停止调光'
        return (direction, step), f'{"增亮" if direction else "调暗"} (步进 {step})'

    if code == '5.001' and len(extra_bytes) >= 1:
        raw = extra_bytes[0]
        pct = int(round(raw * 100.0 / 255.0))
        return pct, f'{pct}% ({raw})'

    if code.startswith('5.') and len(extra_bytes) >= 1:
        raw = extra_bytes[0]
        return raw, str(raw)

    if code == '17.001' and len(extra_bytes) >= 1:
        raw = extra_bytes[0] & 0x3F
        scene_no = raw + 1
        return scene_no, f'场景 {scene_no} (0x{raw:02X})'

    if code == '18.001' and len(extra_bytes) >= 1:
        b0 = extra_bytes[0]
        learn = bool(b0 & 0x80)
        scene_no = (b0 & 0x3F) + 1
        return {'scene': scene_no, 'learn': learn}, f'{"学习" if learn else "调用"}场景 {scene_no} (0x{b0:02X})'

    if code.startswith('9.') and len(extra_bytes) >= 2:
        raw16 = struct.unpack('!H', extra_bytes[:2])[0]
        sign = (raw16 >> 15) & 0x01
        exp = (raw16 >> 11) & 0x0F
        mant = raw16 & 0x07FF
        if sign:
            mant -= 2048
        val = round((0.01 * mant) * (2 ** exp), 2)
        unit = '°C' if code == '9.001' else ('Lux' if code == '9.004' else ('%' if code == '9.007' else ''))
        return val, f'{val}{(" " + unit) if unit else ""}'

    # 无 DPT 或长度不匹配时的通用可读解码
    if is_short:
        return apci_low6, f'{apci_low6} (0x{apci_low6:02X})'
    hx = extra_bytes.hex(' ').upper()
    if len(extra_bytes) == 1:
        return extra_bytes[0], f'{extra_bytes[0]} (0x{hx})'
    return extra_bytes, f'0x{hx}'


# ==================== cEMI 构造与解析 ====================

@dataclass
class KnxTelegram:
    timestamp: str
    direction: str          # 'TX' | 'RX' | 'CON'
    gateway_ip: str
    src_addr: str
    dst_ga: str
    dst_addr_int: int
    apci: str               # 'Write' | 'Read' | 'Response'
    apci_low6: int
    extra_bytes: bytes
    raw_hex: str
    dpt_code: str = ''
    decoded_value: Any = None
    display_value: str = ''
    ga_name: str = ''


def build_cemi_group_frame(
    dst_addr_int: int,
    apci_code: int,
    apci_low6: int = 0,
    extra_bytes: bytes = b'',
    msg_code: int = CEMI_L_DATA_REQ,
    src_addr_int: int = 0x0000,
) -> bytes:
    """构造标准 KNX cEMI L_Data 帧"""
    add_info_len = 0x00
    ctrl1 = 0xBC  # Standard frame, no repeat, normal broadcast, low priority
    ctrl2 = 0xE0  # Group address flag = 1, hop count = 6

    tpci_apci_hi = (apci_code >> 2) & 0x03
    if apci_code == APCI_READ:
        npdu_len = 1
        apci_lo = 0x00
        payload = b''
    elif extra_bytes:
        npdu_len = 1 + len(extra_bytes)
        apci_lo = ((apci_code & 0x03) << 6)
        payload = extra_bytes
    else:
        npdu_len = 1
        apci_lo = ((apci_code & 0x03) << 6) | (apci_low6 & 0x3F)
        payload = b''

    return struct.pack(
        '!BBBBHHBBB',
        msg_code,
        add_info_len,
        ctrl1,
        ctrl2,
        src_addr_int & 0xFFFF,
        dst_addr_int & 0xFFFF,
        npdu_len & 0xFF,
        tpci_apci_hi,
        apci_lo,
    ) + payload


def parse_cemi_frame(cemi: bytes, ga_style: str = 'ThreeLevel') -> Optional[Dict]:
    """解析收到的 cEMI 帧，仅返回群组寻址的 GroupValue Read/Response/Write 报文"""
    if len(cemi) < 10:
        return None
    msg_code = cemi[0]
    if msg_code not in (CEMI_L_DATA_IND, CEMI_L_DATA_CON, CEMI_L_DATA_REQ):
        return None
    add_len = cemi[1]
    pos = 2 + add_len
    if pos + 9 > len(cemi):
        return None
    _ctrl1 = cemi[pos]
    ctrl2 = cemi[pos + 1]
    is_group = bool(ctrl2 & 0x80)
    if not is_group:
        return None

    src_int = struct.unpack('!H', cemi[pos + 2:pos + 4])[0]
    dst_int = struct.unpack('!H', cemi[pos + 4:pos + 6])[0]
    npdu_len = cemi[pos + 6]
    tpci_hi = cemi[pos + 7]
    apci_lo = cemi[pos + 8]

    # 仅处理 Unnumbered Data Packet (TPCI bits 7..2 == 0)
    if (tpci_hi & 0xFC) != 0:
        return None

    apci_4bit = ((tpci_hi & 0x03) << 2) | ((apci_lo >> 6) & 0x03)
    apci_map = {APCI_READ: 'Read', APCI_RESPONSE: 'Response', APCI_WRITE: 'Write'}
    apci_name = apci_map.get(apci_4bit)
    if not apci_name:
        return None

    if npdu_len <= 1:
        apci_low6 = apci_lo & 0x3F
        extra = b''
        raw_payload = bytes([apci_low6]) if apci_name != 'Read' else b''
    else:
        apci_low6 = 0
        extra_end = min(len(cemi), pos + 8 + npdu_len)
        extra = cemi[pos + 9:extra_end]
        raw_payload = extra

    return {
        'msg_code': msg_code,
        'src_int': src_int,
        'src_addr': format_knx_addr(src_int),
        'dst_int': dst_int,
        'dst_ga': format_ga(dst_int, ga_style),
        'apci': apci_name,
        'apci_low6': apci_low6,
        'extra_bytes': extra,
        'raw_hex': raw_payload.hex(' ').upper() if raw_payload else '-',
    }


def _pack_knxnet_pkt(service_type: int, body: bytes) -> bytes:
    return struct.pack('!BBHH', 6, 0x10, service_type, 6 + len(body)) + body


def _pack_hpai(ip: str, port: int) -> bytes:
    return struct.pack('!BB4sH', 8, 0x01, socket.inet_aton(ip), port)


# ==================== Tunneling 单网关会话 ====================

class KnxTunnelSession:
    """
    管理与单台 KNX IP 网关的 Tunneling 长连接：
    - 1 条隧道复用
    - 独立发送队列（默认 80ms 帧间隔，保护 9600 bps KNX TP 总线）
    - 45s CONNECTIONSTATE 心跳保活
    - 自动回复 TUNNELING_ACK 并派发总线报文
    """

    def __init__(
        self,
        gateway_ip: str,
        gateway_port: int = KNX_DEFAULT_PORT,
        local_ip: Optional[str] = None,
        ga_style: str = 'ThreeLevel',
        rate_limit_ms: int = 80,
        on_telegram: Optional[Callable[[KnxTelegram], None]] = None,
        on_state: Optional[Callable[[str, str, str], None]] = None,
        on_log: Optional[Callable[[str], None]] = None,
    ):
        self.gateway_ip = gateway_ip
        self.gateway_port = gateway_port
        self.local_ip = local_ip
        self.ga_style = ga_style
        self.rate_limit_ms = max(20, int(rate_limit_ms))
        self._on_telegram = on_telegram
        self._on_state = on_state
        self._on_log = on_log

        self._sock: Optional[socket.socket] = None
        self._data_endpoint: Tuple[str, int] = (gateway_ip, gateway_port)
        self._ctrl_endpoint: Tuple[str, int] = (gateway_ip, gateway_port)
        self._hpai_local: bytes = b''
        self.channel_id: int = 0
        self.tunnel_addr: str = '-'
        self.connected: bool = False
        self._stopping = threading.Event()

        self._tx_seq = 0
        self._last_rx_seq: Optional[int] = None
        self._ack_event = threading.Event()
        self._ack_seq = -1
        self._ack_status = 0xFF
        self._hb_event = threading.Event()
        self._hb_status = 0xFF
        self._send_lock = threading.Lock()

        self._tx_queue: queue.Queue = queue.Queue()
        self._rx_thread: Optional[threading.Thread] = None
        self._tx_thread: Optional[threading.Thread] = None
        self._hb_thread: Optional[threading.Thread] = None

    def _log(self, msg: str):
        if self._on_log:
            self._on_log(msg)

    def _notify_state(self, state: str, detail: str = ''):
        if self._on_state:
            self._on_state(self.gateway_ip, state, detail)

    def connect(self, timeout: float = 3.0) -> Tuple[bool, str]:
        if self.connected:
            return True, f'已连接 ({self.tunnel_addr})'

        self._stopping.clear()
        bind_ip = resolve_local_ip(self.gateway_ip, self.local_ip)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.bind((bind_ip, 0))
            lip, lport = sock.getsockname()
            sock.settimeout(timeout)

            hpai = _pack_hpai(lip, lport)
            cri = struct.pack('!BBBB', 4, 0x04, 0x02, 0x00)  # TUNNEL_CONNECTION, LINKLAYER
            req = _pack_knxnet_pkt(SVC_CONNECT_REQ, hpai + hpai + cri)
            sock.sendto(req, self._ctrl_endpoint)

            data, _addr = sock.recvfrom(2048)
            if len(data) < 8:
                sock.close()
                return False, 'CONNECT_RESPONSE 报文过短'
            svc = struct.unpack('!H', data[2:4])[0]
            if svc != SVC_CONNECT_RES:
                sock.close()
                return False, f'非预期响应服务码: 0x{svc:04X}'
            ch_id = data[6]
            status = data[7]
            if status != 0x00:
                err_map = {
                    0x22: '不支持该连接类型',
                    0x23: '不支持的连接选项',
                    0x24: '无可用隧道名额（网关连接已满）',
                    0x29: '隧道层不支持',
                }
                sock.close()
                msg = f'网关拒绝隧道连接 (0x{status:02X}: {err_map.get(status, "未知错误")})'
                self._notify_state('error', msg)
                return False, msg

            # 解析 Data Endpoint HPAI & CRD (分配的隧道物理地址)
            data_ip, data_port = self.gateway_ip, self.gateway_port
            if len(data) >= 16:
                ep_ip = socket.inet_ntoa(data[10:14])
                ep_port = struct.unpack('!H', data[14:16])[0]
                if ep_ip != '0.0.0.0' and ep_port > 0:
                    data_ip, data_port = ep_ip, ep_port
            tunnel_addr = '-'
            if len(data) >= 20:
                val = struct.unpack('!H', data[18:20])[0]
                tunnel_addr = format_knx_addr(val)

            self._sock = sock
            self._sock.settimeout(0.5)
            self._hpai_local = hpai
            self._data_endpoint = (data_ip, data_port)
            self.channel_id = ch_id
            self.tunnel_addr = tunnel_addr
            self._tx_seq = 0
            self._last_rx_seq = None
            self.connected = True

            self._rx_thread = threading.Thread(target=self._rx_loop, daemon=True)
            self._tx_thread = threading.Thread(target=self._tx_loop, daemon=True)
            self._hb_thread = threading.Thread(target=self._hb_loop, daemon=True)
            self._rx_thread.start()
            self._tx_thread.start()
            self._hb_thread.start()

            msg = f'隧道已连接 (Ch={ch_id}, 隧道地址={tunnel_addr})'
            self._notify_state('connected', msg)
            self._log(f'[KNX Tunnel] {self.gateway_ip} {msg}')
            return True, msg
        except socket.timeout:
            sock.close()
            msg = f'连接网关 {self.gateway_ip}:{self.gateway_port} 超时'
            self._notify_state('error', msg)
            return False, msg
        except Exception as e:
            sock.close()
            msg = f'连接网关 {self.gateway_ip} 异常: {e}'
            self._notify_state('error', msg)
            return False, msg

    def disconnect(self):
        if self._stopping.is_set():
            return
        self._stopping.set()
        was_conn = self.connected
        self.connected = False
        # 唤醒发送线程退出
        try:
            self._tx_queue.put_nowait(None)
        except Exception:
            pass
        if self._sock:
            if was_conn and self._hpai_local:
                try:
                    body = struct.pack('!BB', self.channel_id, 0) + self._hpai_local
                    self._sock.sendto(_pack_knxnet_pkt(SVC_DISCONNECT_REQ, body), self._ctrl_endpoint)
                except Exception:
                    pass
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None
        if was_conn:
            self._notify_state('disconnected', '已断开')
            self._log(f'[KNX Tunnel] 已断开网关 {self.gateway_ip} (释放隧道 Ch={self.channel_id})')

    def enqueue_cemi(self, cemi: bytes, meta: Dict):
        """将待发送的 cEMI 帧加入限流队列"""
        if not self.connected:
            return
        self._tx_queue.put((cemi, meta))

    def _send_cemi_now(self, cemi: bytes, meta: Dict):
        if not self.connected or not self._sock:
            return
        with self._send_lock:
            seq = self._tx_seq
            conn_hdr = struct.pack('!BBBB', 4, self.channel_id, seq, 0)
            pkt = _pack_knxnet_pkt(SVC_TUNNELING_REQ, conn_hdr + cemi)

            acked = False
            for _attempt in range(2):
                self._ack_event.clear()
                self._ack_seq = seq
                self._ack_status = 0xFF
                try:
                    self._sock.sendto(pkt, self._data_endpoint)
                except Exception as e:
                    self._log(f'[KNX Tunnel] 发送至 {self.gateway_ip} 失败: {e}')
                    break
                if self._ack_event.wait(timeout=1.0) and self._ack_status == 0x00:
                    acked = True
                    break

            self._tx_seq = (self._tx_seq + 1) & 0xFF
            if not acked:
                self._log(f'[KNX Tunnel] 警告: 发往 {self.gateway_ip} (GA={meta.get("dst_ga")}) 未收到 TUNNELING_ACK')

            # 上报 TX 报文到监听台
            if self._on_telegram:
                tg = KnxTelegram(
                    timestamp=datetime.now().strftime('%H:%M:%S.%f')[:-3],
                    direction='TX',
                    gateway_ip=self.gateway_ip,
                    src_addr=self.tunnel_addr,
                    dst_ga=meta.get('dst_ga', ''),
                    dst_addr_int=meta.get('dst_addr_int', 0),
                    apci=meta.get('apci', 'Write'),
                    apci_low6=meta.get('apci_low6', 0),
                    extra_bytes=meta.get('extra_bytes', b''),
                    raw_hex=meta.get('raw_hex', '-'),
                    dpt_code=meta.get('dpt_code', ''),
                    decoded_value=meta.get('value'),
                    display_value=meta.get('display_value', ''),
                    ga_name=meta.get('ga_name', ''),
                )
                self._on_telegram(tg)

    def _tx_loop(self):
        while not self._stopping.is_set():
            try:
                item = self._tx_queue.get(timeout=0.3)
            except queue.Empty:
                continue
            if item is None:
                break
            cemi, meta = item
            if self.connected:
                self._send_cemi_now(cemi, meta)
                # 9600 bps 总线速率保护间隔
                interval = max(0.02, self.rate_limit_ms / 1000.0)
                self._stopping.wait(interval)

    def _rx_loop(self):
        while not self._stopping.is_set() and self._sock:
            try:
                data, _addr = self._sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 6:
                continue
            svc = struct.unpack('!H', data[2:4])[0]

            if svc == SVC_TUNNELING_ACK and len(data) >= 10:
                ch_id, seq, status = data[7], data[8], data[9]
                if ch_id == self.channel_id and seq == self._ack_seq:
                    self._ack_status = status
                    self._ack_event.set()

            elif svc == SVC_TUNNELING_REQ and len(data) >= 10:
                ch_id, seq = data[7], data[8]
                if ch_id != self.channel_id:
                    continue
                # 立即回复 TUNNELING_ACK，防止网关重发或踢掉隧道
                ack_hdr = struct.pack('!BBBB', 4, ch_id, seq, 0x00)
                try:
                    self._sock.sendto(_pack_knxnet_pkt(SVC_TUNNELING_ACK, ack_hdr), self._data_endpoint)
                except Exception:
                    pass
                # 序列号去重
                if self._last_rx_seq == seq:
                    continue
                self._last_rx_seq = seq

                cemi = data[10:]
                parsed = parse_cemi_frame(cemi, self.ga_style)
                if parsed and self._on_telegram:
                    direction = 'CON' if parsed['msg_code'] == CEMI_L_DATA_CON else 'RX'
                    tg = KnxTelegram(
                        timestamp=datetime.now().strftime('%H:%M:%S.%f')[:-3],
                        direction=direction,
                        gateway_ip=self.gateway_ip,
                        src_addr=parsed['src_addr'],
                        dst_ga=parsed['dst_ga'],
                        dst_addr_int=parsed['dst_int'],
                        apci=parsed['apci'],
                        apci_low6=parsed['apci_low6'],
                        extra_bytes=parsed['extra_bytes'],
                        raw_hex=parsed['raw_hex'],
                    )
                    self._on_telegram(tg)

            elif svc == SVC_CONNSTATE_RES and len(data) >= 8:
                if data[6] == self.channel_id:
                    self._hb_status = data[7]
                    self._hb_event.set()

            elif svc == SVC_DISCONNECT_REQ and len(data) >= 8:
                if data[6] == self.channel_id:
                    try:
                        resp = _pack_knxnet_pkt(SVC_DISCONNECT_RES, struct.pack('!BB', self.channel_id, 0x00))
                        self._sock.sendto(resp, self._ctrl_endpoint)
                    except Exception:
                        pass
                    self._log(f'[KNX Tunnel] 网关 {self.gateway_ip} 主动断开了隧道连接')
                    self.connected = False
                    self._stopping.set()
                    self._notify_state('disconnected', '网关主动断开')
                    break

    def _hb_loop(self):
        fail_count = 0
        while not self._stopping.wait(45.0):
            if not self.connected or not self._sock:
                break
            self._hb_event.clear()
            self._hb_status = 0xFF
            try:
                body = struct.pack('!BB', self.channel_id, 0x00) + self._hpai_local
                self._sock.sendto(_pack_knxnet_pkt(SVC_CONNSTATE_REQ, body), self._ctrl_endpoint)
            except Exception:
                fail_count += 1
            else:
                if self._hb_event.wait(timeout=3.0) and self._hb_status == 0x00:
                    fail_count = 0
                else:
                    fail_count += 1
            if fail_count >= 2:
                self._log(f'[KNX Tunnel] 网关 {self.gateway_ip} 心跳超时，连接已断开')
                self.connected = False
                self._stopping.set()
                self._notify_state('disconnected', '心跳超时断开')
                break


# ==================== Routing 组播会话 ====================

class KnxRoutingSession:
    """KNXnet/IP Routing 组播模式 (224.0.23.12:3671)，不占用网关隧道名额"""

    def __init__(
        self,
        local_ip: str = '0.0.0.0',
        mcast_addr: str = KNX_MCAST_ADDR,
        port: int = KNX_DEFAULT_PORT,
        ga_style: str = 'ThreeLevel',
        rate_limit_ms: int = 80,
        on_telegram: Optional[Callable[[KnxTelegram], None]] = None,
        on_state: Optional[Callable[[str, str, str], None]] = None,
        on_log: Optional[Callable[[str], None]] = None,
    ):
        self.local_ip = local_ip or '0.0.0.0'
        self.mcast_addr = mcast_addr
        self.port = port
        self.ga_style = ga_style
        self.rate_limit_ms = max(20, int(rate_limit_ms))
        self._on_telegram = on_telegram
        self._on_state = on_state
        self._on_log = on_log

        self._sock: Optional[socket.socket] = None
        self.connected = False
        self._stopping = threading.Event()
        self._tx_queue: queue.Queue = queue.Queue()

    def connect(self) -> Tuple[bool, str]:
        if self.connected:
            return True, f'组播监听中 ({self.mcast_addr}:{self.port})'
        self._stopping.clear()
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(('', self.port))
            if self.local_ip and self.local_ip != '0.0.0.0':
                s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(self.local_ip))
                mreq = socket.inet_aton(self.mcast_addr) + socket.inet_aton(self.local_ip)
            else:
                mreq = socket.inet_aton(self.mcast_addr) + socket.inet_aton('0.0.0.0')
            s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 16)
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
            s.settimeout(0.5)

            self._sock = s
            self.connected = True
            threading.Thread(target=self._rx_loop, daemon=True).start()
            threading.Thread(target=self._tx_loop, daemon=True).start()
            msg = f'组播 Routing 已启动 ({self.mcast_addr}:{self.port}, 源={self.local_ip})'
            if self._on_state:
                self._on_state(self.mcast_addr, 'connected', msg)
            if self._on_log:
                self._on_log(f'[KNX Routing] {msg}')
            return True, msg
        except Exception as e:
            s.close()
            msg = f'启动组播 Routing 失败: {e}'
            if self._on_state:
                self._on_state(self.mcast_addr, 'error', msg)
            return False, msg

    def disconnect(self):
        if self._stopping.is_set():
            return
        self._stopping.set()
        was = self.connected
        self.connected = False
        try:
            self._tx_queue.put_nowait(None)
        except Exception:
            pass
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None
        if was:
            if self._on_state:
                self._on_state(self.mcast_addr, 'disconnected', '已停止')
            if self._on_log:
                self._on_log('[KNX Routing] 已停止组播监听')

    def enqueue_cemi(self, cemi: bytes, meta: Dict):
        if not self.connected:
            return
        self._tx_queue.put((cemi, meta))

    def _tx_loop(self):
        while not self._stopping.is_set():
            try:
                item = self._tx_queue.get(timeout=0.3)
            except queue.Empty:
                continue
            if item is None:
                break
            cemi, meta = item
            if self.connected and self._sock:
                # Routing 报文使用 L_Data.ind (0x29)
                routing_cemi = bytes([CEMI_L_DATA_IND]) + cemi[1:]
                pkt = _pack_knxnet_pkt(SVC_ROUTING_IND, routing_cemi)
                try:
                    self._sock.sendto(pkt, (self.mcast_addr, self.port))
                    if self._on_telegram:
                        tg = KnxTelegram(
                            timestamp=datetime.now().strftime('%H:%M:%S.%f')[:-3],
                            direction='TX',
                            gateway_ip=self.mcast_addr,
                            src_addr='0.0.0',
                            dst_ga=meta.get('dst_ga', ''),
                            dst_addr_int=meta.get('dst_addr_int', 0),
                            apci=meta.get('apci', 'Write'),
                            apci_low6=meta.get('apci_low6', 0),
                            extra_bytes=meta.get('extra_bytes', b''),
                            raw_hex=meta.get('raw_hex', '-'),
                            dpt_code=meta.get('dpt_code', ''),
                            decoded_value=meta.get('value'),
                            display_value=meta.get('display_value', ''),
                            ga_name=meta.get('ga_name', ''),
                        )
                        self._on_telegram(tg)
                except Exception as e:
                    if self._on_log:
                        self._on_log(f'[KNX Routing] 发送失败: {e}')
                self._stopping.wait(max(0.02, self.rate_limit_ms / 1000.0))

    def _rx_loop(self):
        while not self._stopping.is_set() and self._sock:
            try:
                data, addr = self._sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 16:
                continue
            svc = struct.unpack('!H', data[2:4])[0]
            if svc != SVC_ROUTING_IND:
                continue
            parsed = parse_cemi_frame(data[6:], self.ga_style)
            if parsed and self._on_telegram:
                tg = KnxTelegram(
                    timestamp=datetime.now().strftime('%H:%M:%S.%f')[:-3],
                    direction='RX',
                    gateway_ip=addr[0],
                    src_addr=parsed['src_addr'],
                    dst_ga=parsed['dst_ga'],
                    dst_addr_int=parsed['dst_int'],
                    apci=parsed['apci'],
                    apci_low6=parsed['apci_low6'],
                    extra_bytes=parsed['extra_bytes'],
                    raw_hex=parsed['raw_hex'],
                )
                self._on_telegram(tg)


# ==================== 多网关连接管理器 ====================

class KnxConnectionManager:
    """
    统一管理多台 KNX IP 网关的长连接池、组播 Routing 模式、限流队列与只读安全模式。
    - 每台网关 IP 至多保持 1 条 Tunneling 隧道
    - 支持 'auto' (按支线自动路由)、'single' (指定单网关)、'routing' (组播 224.0.23.12)
    - safe_mode=True 时在底层强制拦截一切 GroupValueWrite，仅允许 Read 与监听
    """

    def __init__(
        self,
        local_ip_resolver: Optional[Callable[[str], str]] = None,
        on_telegram: Optional[Callable[[KnxTelegram], None]] = None,
        on_state: Optional[Callable[[str, str, str], None]] = None,
        on_log: Optional[Callable[[str], None]] = None,
    ):
        self._local_ip_resolver = local_ip_resolver
        self._on_telegram = on_telegram
        self._on_state = on_state
        self._on_log = on_log

        self.mode: str = 'auto'  # 'auto' | 'single' | 'routing'
        self.fixed_gateway_ip: str = ''
        self.gateway_port: int = KNX_DEFAULT_PORT
        self.ga_style: str = 'ThreeLevel'
        self.rate_limit_ms: int = 80
        self.safe_mode: bool = True

        self._lock = threading.Lock()
        self._tunnels: Dict[str, KnxTunnelSession] = {}
        self._routing: Optional[KnxRoutingSession] = None

    def set_rate_limit(self, ms: int):
        self.rate_limit_ms = max(20, min(500, int(ms)))
        with self._lock:
            for s in self._tunnels.values():
                s.rate_limit_ms = self.rate_limit_ms
            if self._routing:
                self._routing.rate_limit_ms = self.rate_limit_ms

    def set_ga_style(self, style: str):
        self.ga_style = style or 'ThreeLevel'
        with self._lock:
            for s in self._tunnels.values():
                s.ga_style = self.ga_style
            if self._routing:
                self._routing.ga_style = self.ga_style

    def active_gateways(self) -> List[str]:
        with self._lock:
            res = [ip for ip, s in self._tunnels.items() if s.connected]
            if self._routing and self._routing.connected:
                res.append(f'组播:{self._routing.mcast_addr}')
            return res

    def is_gateway_connected(self, gw_ip: str) -> bool:
        with self._lock:
            if self.mode == 'routing':
                return bool(self._routing and self._routing.connected)
            s = self._tunnels.get(gw_ip)
            return bool(s and s.connected)

    def connect_gateway(self, gateway_ip: str, port: Optional[int] = None) -> Tuple[bool, str]:
        gw_port = port or self.gateway_port
        with self._lock:
            existing = self._tunnels.get(gateway_ip)
            if existing and existing.connected:
                return True, f'已连接 ({existing.tunnel_addr})'
            if existing:
                existing.disconnect()
            lip = self._local_ip_resolver(gateway_ip) if self._local_ip_resolver else None
            sess = KnxTunnelSession(
                gateway_ip=gateway_ip,
                gateway_port=gw_port,
                local_ip=lip,
                ga_style=self.ga_style,
                rate_limit_ms=self.rate_limit_ms,
                on_telegram=self._on_telegram,
                on_state=self._on_state,
                on_log=self._on_log,
            )
            self._tunnels[gateway_ip] = sess

        ok, msg = sess.connect()
        if not ok:
            with self._lock:
                if self._tunnels.get(gateway_ip) is sess:
                    del self._tunnels[gateway_ip]
        return ok, msg

    def connect_routing(self, local_ip: Optional[str] = None) -> Tuple[bool, str]:
        with self._lock:
            if self._routing and self._routing.connected:
                return True, '组播 Routing 已运行'
            if self._routing:
                self._routing.disconnect()
            lip = local_ip or (self._local_ip_resolver(KNX_MCAST_ADDR) if self._local_ip_resolver else '0.0.0.0')
            self._routing = KnxRoutingSession(
                local_ip=lip,
                mcast_addr=KNX_MCAST_ADDR,
                port=self.gateway_port,
                ga_style=self.ga_style,
                rate_limit_ms=self.rate_limit_ms,
                on_telegram=self._on_telegram,
                on_state=self._on_state,
                on_log=self._on_log,
            )
        return self._routing.connect()

    def disconnect_gateway(self, gateway_ip: str):
        with self._lock:
            sess = self._tunnels.pop(gateway_ip, None)
        if sess:
            sess.disconnect()

    def disconnect_all(self):
        with self._lock:
            tunnels = list(self._tunnels.values())
            self._tunnels.clear()
            routing = self._routing
            self._routing = None
        for s in tunnels:
            s.disconnect()
        if routing:
            routing.disconnect()

    def _pick_session(self, target_gw_ip: str, auto_connect: bool = True) -> Tuple[Optional[Any], str]:
        if self.mode == 'routing':
            if not (self._routing and self._routing.connected):
                if not auto_connect:
                    return None, '组播 Routing 未连接'
                ok, msg = self.connect_routing()
                if not ok:
                    return None, msg
            return self._routing, ''

        gw_ip = self.fixed_gateway_ip if self.mode == 'single' else (target_gw_ip or self.fixed_gateway_ip)
        if not gw_ip:
            return None, '未指定目标 KNX IP 网关地址（请在顶部选择或输入网关 IP）'

        with self._lock:
            sess = self._tunnels.get(gw_ip)
            if sess and sess.connected:
                return sess, ''

        if not auto_connect:
            return None, f'网关 {gw_ip} 尚未建立隧道连接'

        ok, msg = self.connect_gateway(gw_ip)
        if not ok:
            return None, msg
        with self._lock:
            return self._tunnels.get(gw_ip), ''

    def group_write(
        self,
        ga_str: str,
        dpt_code: str,
        value: Any,
        target_gw_ip: str = '',
        ga_name: str = '',
    ) -> Tuple[bool, str]:
        if self.safe_mode:
            return False, '当前处于【安全模式 / 仅监听】，已拦截写操作！请先取消安全模式锁定。'
        try:
            dst_int = parse_ga_str(ga_str)
            low6, extra, disp = encode_dpt(dpt_code, value)
        except Exception as e:
            return False, f'报文编码失败: {e}'

        sess, err = self._pick_session(target_gw_ip, auto_connect=True)
        if not sess:
            return False, err

        cemi = build_cemi_group_frame(dst_int, APCI_WRITE, low6, extra)
        raw_hex = extra.hex(' ').upper() if extra else f'{low6:02X}'
        sess.enqueue_cemi(cemi, {
            'dst_ga': ga_str,
            'dst_addr_int': dst_int,
            'apci': 'Write',
            'apci_low6': low6,
            'extra_bytes': extra,
            'raw_hex': raw_hex,
            'dpt_code': dpt_code,
            'value': value,
            'display_value': disp,
            'ga_name': ga_name,
        })
        return True, f'已入队发送 {ga_str} = {disp}'

    def group_read(
        self,
        ga_str: str,
        dpt_code: str = '',
        target_gw_ip: str = '',
        ga_name: str = '',
    ) -> Tuple[bool, str]:
        try:
            dst_int = parse_ga_str(ga_str)
        except Exception as e:
            return False, f'群组地址解析失败: {e}'

        sess, err = self._pick_session(target_gw_ip, auto_connect=True)
        if not sess:
            return False, err

        cemi = build_cemi_group_frame(dst_int, APCI_READ)
        sess.enqueue_cemi(cemi, {
            'dst_ga': ga_str,
            'dst_addr_int': dst_int,
            'apci': 'Read',
            'apci_low6': 0,
            'extra_bytes': b'',
            'raw_hex': '-',
            'dpt_code': dpt_code,
            'value': None,
            'display_value': '状态查询',
            'ga_name': ga_name,
        })
        return True, f'已入队查询 {ga_str}'
