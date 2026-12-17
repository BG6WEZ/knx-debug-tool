# -*- coding: utf-8 -*-
"""双 Socket 轻量级 KNX 调试用 DHCP 服务器 (RFC 2131)"""

import select
import socket
import struct
import threading
import time
from datetime import datetime
from typing import Callable, Dict, Optional

DHCP_MAGIC_COOKIE = b'\x63\x82\x53\x63'

MSG_TYPES = {
    1: 'DHCPDISCOVER',
    2: 'DHCPOFFER',
    3: 'DHCPREQUEST',
    4: 'DHCPDECLINE',
    5: 'DHCPACK',
    6: 'DHCPNAK',
    7: 'DHCPRELEASE',
    8: 'DHCPINFORM',
}


def ip_to_bytes(ip_str: str) -> bytes:
    return socket.inet_aton(ip_str)


def bytes_to_ip(b: bytes) -> str:
    return socket.inet_ntoa(b)


def ip_to_int(ip_str: str) -> int:
    return struct.unpack('!I', socket.inet_aton(ip_str))[0]


def int_to_ip(val: int) -> str:
    return socket.inet_ntoa(struct.pack('!I', val))


def format_mac(mac_bytes: bytes) -> str:
    return ':'.join(f'{b:02X}' for b in mac_bytes[:6])


def parse_dhcp_options(data: bytes) -> dict:
    options = {}
    i = 0
    n = len(data)
    while i < n:
        code = data[i]
        if code == 0:
            i += 1
            continue
        if code == 255:
            break
        if i + 1 >= n:
            break
        length = data[i + 1]
        options[code] = data[i + 2:i + 2 + length]
        i += 2 + length
    return options


def build_dhcp_packet(
    msg_type: int,
    xid: bytes,
    chaddr: bytes,
    yiaddr: str,
    server_ip: str,
    subnet_mask: str,
    gateway_ip: str,
    lease_time: int = 3600,
    flags: int = 0x8000,
) -> bytes:
    header = struct.pack(
        '!BBBB4sHH4s4s4s4s16s64s128s',
        2, 1, 6, 0,
        xid, 0, flags,
        b'\x00\x00\x00\x00',
        ip_to_bytes(yiaddr),
        ip_to_bytes(server_ip),
        b'\x00\x00\x00\x00',
        chaddr[:16].ljust(16, b'\x00'),
        b'\x00' * 64,
        b'\x00' * 128,
    )
    opts = bytearray(DHCP_MAGIC_COOKIE)
    opts += bytes([53, 1, msg_type])
    opts += bytes([54, 4]) + ip_to_bytes(server_ip)
    opts += bytes([51, 4]) + struct.pack('!I', lease_time)
    opts += bytes([1, 4]) + ip_to_bytes(subnet_mask)
    if gateway_ip:
        opts += bytes([3, 4]) + ip_to_bytes(gateway_ip)
    opts += bytes([255])
    packet = header + bytes(opts)
    if len(packet) < 300:
        packet += b'\x00' * (300 - len(packet))
    return packet


class KnxDhcpServer:
    def __init__(
        self,
        server_ip: str,
        pool_start: str,
        pool_end: str,
        subnet_mask: str = '255.255.255.0',
        gateway_ip: str = '',
        lease_time: int = 3600,
        log_cb: Optional[Callable[[str], None]] = None,
        lease_cb: Optional[Callable[[Dict[str, Dict]], None]] = None,
    ):
        self.server_ip = server_ip
        self.pool_start = pool_start
        self.pool_end = pool_end
        self.subnet_mask = subnet_mask
        self.gateway_ip = gateway_ip
        self.lease_time = lease_time
        self.log_cb = log_cb
        self.lease_cb = lease_cb

        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._recv_sock: Optional[socket.socket] = None
        self._send_sock: Optional[socket.socket] = None
        self.leases: Dict[str, Dict] = {}

        s_int = ip_to_int(pool_start)
        e_int = ip_to_int(pool_end)
        if e_int < s_int:
            s_int, e_int = e_int, s_int
        self._pool = [int_to_ip(i) for i in range(s_int, min(e_int + 1, s_int + 254))]

    def _log(self, msg: str):
        now = datetime.now().strftime('%H:%M:%S')
        if self.log_cb:
            self.log_cb(f'[{now}] {msg}')

    def _alloc_ip(self, mac_str: str, req_ip: Optional[str] = None, hostname: str = '') -> str:
        now_str = datetime.now().strftime('%H:%M:%S')
        if mac_str in self.leases:
            self.leases[mac_str]['time'] = now_str
            if hostname:
                self.leases[mac_str]['hostname'] = hostname
            return self.leases[mac_str]['ip']

        used = {v['ip'] for v in self.leases.values()}
        chosen = None
        if req_ip and req_ip in self._pool and req_ip not in used:
            chosen = req_ip
        else:
            for ip in self._pool:
                if ip not in used:
                    chosen = ip
                    break
        if not chosen:
            chosen = self._pool[0]

        self.leases[mac_str] = {
            'mac': mac_str,
            'ip': chosen,
            'hostname': hostname or '-',
            'time': now_str,
            'state': 'OFFERED',
        }
        return chosen

    def start(self):
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop_event.set()
        for s in (self._recv_sock, self._send_sock):
            if s:
                try:
                    s.close()
                except Exception:
                    pass
        self._recv_sock = None
        self._send_sock = None
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    @property
    def is_running(self) -> bool:
        return bool(self._thread and self._thread.is_alive() and not self._stop_event.is_set())

    def _run(self):
        recv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        recv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        recv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)

        send_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        send_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        send_sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)

        self._recv_sock = recv_sock
        self._send_sock = send_sock

        warned = False
        while not self._stop_event.is_set():
            try:
                send_sock.bind((self.server_ip, 67))
                recv_sock.bind(('0.0.0.0', 67))
                break
            except OSError as e:
                if getattr(e, 'winerror', None) == 10049:
                    if not warned:
                        self._log(f'等待网卡 IP {self.server_ip} 就绪（请确认网线已插好且已配置该静态 IP）...')
                        warned = True
                    time.sleep(1.2)
                else:
                    self._log(f'绑定 UDP 67 端口失败: {e}（请确认以管理员身份运行且无其他 DHCP 冲突）')
                    return

        if self._stop_event.is_set():
            return

        self._log(f'DHCP 服务已启动！监听网卡 {self.server_ip} (UDP 67)，地址池 {self.pool_start} ~ {self.pool_end}')

        try:
            while not self._stop_event.is_set():
                try:
                    readable, _, _ = select.select([send_sock, recv_sock], [], [], 0.5)
                except OSError:
                    break
                for s in readable:
                    try:
                        data, _ = s.recvfrom(4096)
                    except OSError:
                        continue
                    if len(data) < 240 or data[0] != 1 or data[236:240] != DHCP_MAGIC_COOKIE:
                        continue
                    xid = data[4:8]
                    chaddr = data[28:44]
                    mac_str = format_mac(chaddr)
                    options = parse_dhcp_options(data[240:])
                    mt_b = options.get(53)
                    if not mt_b:
                        continue
                    mt = mt_b[0]
                    hostname = options.get(12, b'').decode('utf-8', errors='ignore')
                    req_ip = bytes_to_ip(options[50]) if 50 in options and len(options[50]) == 4 else None

                    if mt == 1:  # DHCPDISCOVER
                        offer_ip = self._alloc_ip(mac_str, req_ip, hostname)
                        self._log(f'收到 DISCOVER | MAC={mac_str} -> 预分配 {offer_ip}')
                        reply = build_dhcp_packet(
                            2, xid, chaddr, offer_ip, self.server_ip,
                            self.subnet_mask, self.gateway_ip, self.lease_time,
                        )
                        send_sock.sendto(reply, ('255.255.255.255', 68))
                        if self.lease_cb:
                            self.lease_cb(dict(self.leases))

                    elif mt == 3:  # DHCPREQUEST
                        assigned_ip = self._alloc_ip(mac_str, req_ip, hostname)
                        self.leases[mac_str]['state'] = '已分配 (ACK)'
                        self._log(f'收到 REQUEST  | MAC={mac_str} -> 成功分配 IP: {assigned_ip}')
                        reply = build_dhcp_packet(
                            5, xid, chaddr, assigned_ip, self.server_ip,
                            self.subnet_mask, self.gateway_ip, self.lease_time,
                        )
                        send_sock.sendto(reply, ('255.255.255.255', 68))
                        if self.lease_cb:
                            self.lease_cb(dict(self.leases))

                    elif mt == 7:  # DHCPRELEASE
                        removed = self.leases.pop(mac_str, None)
                        self._log(f'收到 RELEASE  | MAC={mac_str} 释放 {removed["ip"] if removed else "-"}')
                        if self.lease_cb:
                            self.lease_cb(dict(self.leases))
        finally:
            self._log('DHCP 服务已停止。')
