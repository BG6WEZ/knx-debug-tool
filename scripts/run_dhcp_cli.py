#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
命令行版 KNX IP 网关直连调试用轻量级 DHCP 服务器 (RFC 2131)。

需以管理员权限运行，并确保 Windows 防火墙已放行入站 UDP 67/68。

用法示例：
    python scripts/run_dhcp_cli.py --server-ip 192.168.10.200 --pool-start 192.168.10.210 --pool-end 192.168.10.220
"""

import argparse
import os
import sys
import time

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from dhcp_server import KnxDhcpServer


def main() -> int:
    parser = argparse.ArgumentParser(
        description='轻量级双 Socket DHCP 服务器（用于给默认 DHCP 模式的 KNX IP 网关分配临时 IP）'
    )
    parser.add_argument('--server-ip', required=True, help='本机有线网卡已配置的静态 IP 地址（监听与发包源）')
    parser.add_argument('--pool-start', required=True, help='DHCP 地址池起始 IP')
    parser.add_argument('--pool-end', required=True, help='DHCP 地址池结束 IP')
    parser.add_argument('--mask', default='255.255.255.0', help='子网掩码（默认 255.255.255.0）')
    parser.add_argument('--gateway', default='', help='下发给客户端的默认网关 IP（可选）')
    parser.add_argument('--lease-time', type=int, default=3600, help='租约时长（秒，默认 3600）')
    args = parser.parse_args()

    server = KnxDhcpServer(
        server_ip=args.server_ip,
        pool_start=args.pool_start,
        pool_end=args.pool_end,
        subnet_mask=args.mask,
        gateway_ip=args.gateway,
        lease_time=args.lease_time,
        log_cb=lambda msg: print(msg, flush=True),
    )

    server.start()
    print('按 Ctrl+C 停止 DHCP 服务...', flush=True)
    try:
        while server.is_running:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print('\n正在停止 DHCP 服务...', flush=True)
    finally:
        server.stop()
    return 0


if __name__ == '__main__':
    sys.exit(main())
