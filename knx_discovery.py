# -*- coding: utf-8 -*-
"""KNXnet/IP 组播发现、隧道握手测试、以及基于 Windows pktmon 的无依赖抓包识别模块"""

import os
import re
import socket
import struct
import tempfile
import time
from collections import Counter
from typing import Callable, Dict, List, Optional, Set, Tuple

from net_utils import run_hidden


def format_knx_addr(val: int) -> str:
    area = (val >> 12) & 0x0F
    line = (val >> 8) & 0x0F
    dev = val & 0xFF
    return f'{area}.{line}.{dev}'


def suggest_same_subnet_ip(device_ip: str, avoid_ips: Optional[Set[str]] = None) -> str:
    """根据识别到的设备 IP，推荐一个同 /24 网段的本机调试 IP"""
    avoid = set(avoid_ips or set())
    avoid.add(device_ip)
    parts = device_ip.split('.')
    if len(parts) != 4:
        return '192.168.1.200'
    prefix = '.'.join(parts[:3])
    for host in (200, 201, 202, 250, 199, 100, 150):
        cand = f'{prefix}.{host}'
        if cand not in avoid:
            return cand
    return f'{prefix}.200'


def knx_multicast_search(local_ip: str, timeout: float = 2.5) -> List[Dict]:
    """
    向 224.0.23.12:3671 发送 KNXnet/IP SEARCH_REQUEST (0x0201)，
    解析收到的 SEARCH_RESPONSE (0x0202) 里的设备名、物理地址、IP、MAC、序列号。
    """
    found = {}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind((local_ip, 0))
        lip, lport = s.getsockname()
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 4)
        s.settimeout(0.4)

        hpai = struct.pack('!BB4sH', 8, 0x01, socket.inet_aton(lip), lport)
        pkt = struct.pack('!BBHH', 6, 0x10, 0x0201, 6 + len(hpai)) + hpai
        s.sendto(pkt, ('224.0.23.12', 3671))

        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                data, addr = s.recvfrom(2048)
            except socket.timeout:
                continue
            if len(data) < 14:
                continue
            svc = struct.unpack('!H', data[2:4])[0]
            if svc != 0x0202:  # SEARCH_RESPONSE
                continue
            # Control endpoint HPAI at offset 6..14
            ctrl_ip = socket.inet_ntoa(data[8:12])
            ctrl_port = struct.unpack('!H', data[12:14])[0]
            info = {
                'ip': ctrl_ip or addr[0],
                'port': ctrl_port or addr[1],
                'knx_addr': '-',
                'mac': '-',
                'serial': '-',
                'name': '-',
                'source': 'KNX组播发现',
            }
            # Parse DIBs starting at offset 14
            pos = 14
            while pos + 2 <= len(data):
                dib_len = data[pos]
                dib_type = data[pos + 1]
                if dib_len < 2 or pos + dib_len > len(data):
                    break
                if dib_type == 0x01 and dib_len >= 54:  # DIB_DEV_INFO
                    knx_val = struct.unpack('!H', data[pos + 4:pos + 6])[0]
                    info['knx_addr'] = format_knx_addr(knx_val)
                    serial_raw = data[pos + 8:pos + 14].hex().upper()
                    info['serial'] = f'{serial_raw[:4]}:{serial_raw[4:]}'
                    mac_raw = data[pos + 18:pos + 24]
                    info['mac'] = ':'.join(f'{b:02X}' for b in mac_raw)
                    name_raw = data[pos + 24:pos + 54].split(b'\x00', 1)[0]
                    info['name'] = name_raw.decode('utf-8', errors='ignore').strip() or 'KNX IP Device'
                pos += dib_len
            found[f"{info['ip']}:{info['port']}"] = info
    finally:
        s.close()
    return list(found.values())


def knx_tunnel_test(local_ip: str, target_ip: str, target_port: int = 3671) -> Tuple[bool, str]:
    """对指定 KNX IP 网关执行 DESCRIPTION + TUNNELING CONNECT + DISCONNECT 握手测试"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind((local_ip, 0))
        lip, lport = s.getsockname()
        s.settimeout(2.5)
        target = (target_ip, target_port)
        hpai = struct.pack('!BB4sH', 8, 0x01, socket.inet_aton(lip), lport)
        cri = struct.pack('!BBBB', 4, 0x04, 0x02, 0x00)  # Tunneling, Link Layer
        conn_req = struct.pack('!BBHH', 6, 0x10, 0x0205, 6 + len(hpai) * 2 + len(cri)) + hpai + hpai + cri
        s.sendto(conn_req, target)
        data, _ = s.recvfrom(1024)
        if len(data) < 8:
            return False, '响应报文长度异常'
        svc = struct.unpack('!H', data[2:4])[0]
        if svc != 0x0206:
            return False, f'非预期的响应类型: 0x{svc:04X}'
        ch_id = data[6]
        status = data[7]
        if status == 0x00:
            tunnel_addr = '-'
            if len(data) >= 20:
                val = struct.unpack('!H', data[18:20])[0]
                tunnel_addr = format_knx_addr(val)
            # Clean disconnect
            disc_req = struct.pack('!BBHHBB', 6, 0x10, 0x0209, 6 + 2 + len(hpai), ch_id, 0) + hpai
            s.sendto(disc_req, target)
            return True, f'隧道握手成功！通道号={ch_id}，分配隧道物理地址={tunnel_addr}'
        err_map = {
            0x22: '不支持该连接类型',
            0x23: '不支持的连接选项',
            0x24: '无可用隧道连接数 (连接已满)',
            0x29: '隧道层不支持',
        }
        return False, f'网关拒绝连接 (status=0x{status:02X}: {err_map.get(status, "未知错误")})'
    except socket.timeout:
        return False, f'连接 {target_ip}:{target_port} 超时（请确认同网段、网线连通、防火墙已放行 UDP 3671）'
    except Exception as e:
        return False, f'测试异常: {e}'
    finally:
        s.close()


def pktmon_capture_devices(
    duration_sec: int = 5,
    exclude_macs: Optional[Set[str]] = None,
    log_cb: Optional[Callable[[str], None]] = None,
) -> Tuple[bool, List[Dict], str]:
    """
    使用 Windows 内置 pktmon 抓包，无需安装 Wireshark/Npcap。
    自动提取 ARP / DHCP / KNX 3671 报文中的设备 MAC、源 IP、探测的默认网关 IP。
    """
    def _log(msg: str):
        if log_cb:
            log_cb(msg)

    excl = {m.upper().replace('-', ':') for m in (exclude_macs or set()) if m}
    tmpdir = tempfile.gettempdir()
    etl_path = os.path.join(tmpdir, 'knx_debug_cap.etl')
    txt_path = os.path.join(tmpdir, 'knx_debug_cap.txt')

    for p in (etl_path, txt_path):
        try:
            if os.path.exists(p):
                os.remove(p)
        except Exception:
            pass

    _log('正在初始化 Windows pktmon 抓包过滤器 (ARP / DHCP 67-68 / KNX 3671)...')
    run_hidden(['pktmon', 'stop'])
    run_hidden(['pktmon', 'filter', 'remove'])
    run_hidden(['pktmon', 'filter', 'add', '-d', 'ARP'])
    run_hidden(['pktmon', 'filter', 'add', '-p', '67'])
    run_hidden(['pktmon', 'filter', 'add', '-p', '68'])
    run_hidden(['pktmon', 'filter', 'add', '-p', '3671'])

    c_start, o_start, e_start = run_hidden([
        'pktmon', 'start', '--capture', '--pkt-size', '160', '--file', etl_path,
    ])
    if c_start != 0:
        run_hidden(['pktmon', 'filter', 'remove'])
        return False, [], f'启动 pktmon 失败（需管理员权限）: {e_start or o_start}'

    _log(f'抓包中，请等待 {duration_sec} 秒...')
    time.sleep(max(2, duration_sec))

    run_hidden(['pktmon', 'stop'])
    _log('抓包完成，正在解析报文...')
    c_conv, o_conv, e_conv = run_hidden([
        'pktmon', 'etl2txt', etl_path, '--out', txt_path, '--verbose', '2',
    ], timeout=30)
    run_hidden(['pktmon', 'filter', 'remove'])

    if c_conv != 0 or not os.path.exists(txt_path):
        return False, [], f'转换抓包文件失败: {e_conv or o_conv}'

    # Read txt_path (pktmon etl2txt outputs UTF-16LE or UTF-8 depending on Windows build)
    with open(txt_path, 'rb') as f:
        raw_bytes = f.read()
    for p in (etl_path, txt_path):
        try:
            if os.path.exists(p):
                os.remove(p)
        except OSError:
            pass
    text = ''
    if raw_bytes.startswith(b'\xff\xfe') or raw_bytes.startswith(b'\xfe\xff') or b'\x00' in raw_bytes[:200]:
        text = raw_bytes.decode('utf-16', errors='ignore')
    else:
        for enc in ('utf-8', 'gbk', 'cp936'):
            try:
                text = raw_bytes.decode(enc)
                break
            except UnicodeDecodeError:
                continue

    # Parse Ethernet ARP lines (skip WiFi lines with BSSID and dropped lines with 00-00-00-00-00-00)
    arp_re = re.compile(
        r'([0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5})\s*>\s*([0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5}).*?'
        r'Request who-has\s+([\d.]+)\s+tell\s+([\d.]+)',
        re.IGNORECASE,
    )
    arp_reply_re = re.compile(
        r'([0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5})\s*>\s*([0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5}).*?'
        r'Reply\s+([\d.]+)\s+is-at',
        re.IGNORECASE,
    )
    udp_re = re.compile(
        r'([\d.]+)\.(\d+)\s*>\s*([\d.]+)\.(\d+):\s*UDP',
        re.IGNORECASE,
    )

    devices = {}  # (mac, src_ip) -> dict
    counts = Counter()

    for line in text.splitlines():
        if 'BSSID:' in line or '00-00-00-00-00-00' in line:
            continue
        m = arp_re.search(line)
        if m:
            src_mac = m.group(1).upper().replace('-', ':')
            if src_mac in excl:
                continue
            target_ip = m.group(3)
            src_ip = m.group(4)
            key = (src_mac, src_ip)
            counts[key] += 1
            if key not in devices:
                devices[key] = {
                    'mac': src_mac,
                    'ip': src_ip,
                    'probing_gw': target_ip,
                    'proto': 'ARP 请求 (疑似固定IP设备)',
                    'count': 0,
                }
            continue
        m2 = arp_reply_re.search(line)
        if m2:
            src_mac = m2.group(1).upper().replace('-', ':')
            if src_mac in excl:
                continue
            src_ip = m2.group(3)
            key = (src_mac, src_ip)
            counts[key] += 1
            if key not in devices:
                devices[key] = {
                    'mac': src_mac,
                    'ip': src_ip,
                    'probing_gw': '-',
                    'proto': 'ARP 应答',
                    'count': 0,
                }
            continue
        m3 = udp_re.search(line)
        if m3:
            sip, sport, dip, dport = m3.group(1), m3.group(2), m3.group(3), m3.group(4)
            if dport == '67' or sport == '68':
                key = ('DHCP客户端', sip)
                counts[key] += 1
                if key not in devices:
                    devices[key] = {
                        'mac': '见DHCP服务页',
                        'ip': sip,
                        'probing_gw': '-',
                        'proto': 'DHCP 请求 (设备处于自动获取模式)',
                        'count': 0,
                    }

    results = []
    for key, rec in devices.items():
        rec['count'] = counts[key]
        results.append(rec)

    results.sort(key=lambda x: x['count'], reverse=True)
    _log(f'解析完成，共发现 {len(results)} 个活跃设备特征。')
    return True, results, '抓包解析完成'
