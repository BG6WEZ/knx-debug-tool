# -*- coding: utf-8 -*-
"""Windows 网卡管理、多 IP 配置、防火墙放行、配置备份恢复工具模块"""

import ctypes
import json
import os
import re
import subprocess
import sys
from typing import Dict, List, Optional, Tuple

CREATE_NO_WINDOW = 0x08000000


def get_app_dir() -> str:
    if getattr(sys, 'frozen', False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def get_resource_path(rel_path: str) -> str:
    """获取打包进 PyInstaller _MEIPASS 或本地开发目录的资源文件路径"""
    base = getattr(sys, '_MEIPASS', os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, rel_path)


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def run_hidden(cmd: List[str], timeout: int = 15) -> Tuple[int, str, str]:
    """静默执行命令（不弹出黑框）"""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
        )
        # Windows 中文环境 netsh/ping 常输出 GBK，PowerShell 可指定 UTF-8
        def decode(b: bytes) -> str:
            for enc in ('utf-8', 'gbk', 'cp936'):
                try:
                    return b.decode(enc)
                except UnicodeDecodeError:
                    continue
            return b.decode('utf-8', errors='ignore')

        return proc.returncode, decode(proc.stdout), decode(proc.stderr)
    except subprocess.TimeoutExpired:
        return -1, '', '命令执行超时'
    except Exception as e:
        return -1, '', str(e)


def prefix_to_mask(prefix: int) -> str:
    try:
        p = int(prefix)
        bits = (0xFFFFFFFF << (32 - p)) & 0xFFFFFFFF if p > 0 else 0
        return '.'.join(str((bits >> (8 * i)) & 0xFF) for i in (3, 2, 1, 0))
    except Exception:
        return '255.255.255.0'


def list_adapters() -> List[Dict]:
    """通过 PowerShell 获取所有物理及主要网卡信息（含多 IP 列表与 ifIndex）"""
    ps_script = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$adapters = Get-NetAdapter | Sort-Object -Property @{Expression={$_.Status -eq 'Up'}; Descending=$true}, Name
$result = @()
foreach ($a in $adapters) {
    $ips = @(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike '169.254.*' } |
        ForEach-Object { @{ IP = $_.IPAddress; Prefix = $_.PrefixLength } })
    $cfg = Get-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
    $gw = (Get-NetRoute -InterfaceIndex $a.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -First 1).NextHop
    $result += @{
        Name = $a.Name
        Desc = $a.InterfaceDescription
        ifIndex = [int]$a.ifIndex
        Status = [string]$a.Status
        LinkSpeed = [string]$a.LinkSpeed
        Mac = [string]$a.MacAddress
        Dhcp = if ($cfg) { [string]$cfg.Dhcp } else { 'Unknown' }
        Gateway = if ($gw) { [string]$gw } else { '' }
        IPs = $ips
    }
}
$result | ConvertTo-Json -Depth 4 -Compress
"""
    code, out, err = run_hidden(
        ['powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', ps_script],
        timeout=15,
    )
    if code != 0 or not out.strip():
        return []
    try:
        data = json.loads(out.strip())
        if isinstance(data, dict):
            data = [data]
        return data
    except Exception:
        return []


def set_static_ip(if_index: int, ip: str, mask: str = '255.255.255.0', gateway: str = '') -> Tuple[bool, str]:
    cmd = [
        'netsh', 'interface', 'ipv4', 'set', 'address',
        f'name={if_index}', 'source=static', f'address={ip}', f'mask={mask}',
    ]
    if gateway.strip():
        cmd.append(f'gateway={gateway.strip()}')
    else:
        cmd.append('gateway=none')
    code, out, err = run_hidden(cmd)
    ok = (code == 0)
    return ok, (out.strip() or err.strip() or ('设置成功' if ok else '设置失败'))


def add_secondary_ip(if_index: int, ip: str, mask: str = '255.255.255.0') -> Tuple[bool, str]:
    cmd = [
        'netsh', 'interface', 'ipv4', 'add', 'address',
        f'name={if_index}', f'address={ip}', f'mask={mask}',
    ]
    code, out, err = run_hidden(cmd)
    ok = (code == 0)
    return ok, (out.strip() or err.strip() or ('添加成功' if ok else '添加失败'))


def delete_ip(if_index: int, ip: str) -> Tuple[bool, str]:
    cmd = [
        'netsh', 'interface', 'ipv4', 'delete', 'address',
        f'name={if_index}', f'address={ip}',
    ]
    code, out, err = run_hidden(cmd)
    ok = (code == 0)
    return ok, (out.strip() or err.strip() or ('删除成功' if ok else '删除失败'))


def set_dhcp(if_index: int) -> Tuple[bool, str]:
    cmd = ['netsh', 'interface', 'ipv4', 'set', 'address', f'name={if_index}', 'source=dhcp']
    code, out, err = run_hidden(cmd)
    ok = (code == 0)
    return ok, (out.strip() or err.strip() or ('已切换为 DHCP 自动获取' if ok else '切换失败'))


def allow_knx_firewall() -> Tuple[bool, str]:
    run_hidden(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', 'name=KNX_DEBUG_DHCP'])
    run_hidden(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', 'name=KNX_DEBUG_3671'])
    c1, o1, e1 = run_hidden([
        'netsh', 'advfirewall', 'firewall', 'add', 'rule',
        'name=KNX_DEBUG_DHCP', 'dir=in', 'action=allow', 'protocol=UDP',
        'localport=67,68', 'profile=any',
    ])
    c2, o2, e2 = run_hidden([
        'netsh', 'advfirewall', 'firewall', 'add', 'rule',
        'name=KNX_DEBUG_3671', 'dir=in', 'action=allow', 'protocol=UDP',
        'localport=3671', 'profile=any',
    ])
    if c1 == 0 and c2 == 0:
        return True, '已放行防火墙入站规则：UDP 67/68 (DHCP) 与 UDP 3671 (KNXnet/IP)'
    return False, f'{e1 or o1} {e2 or o2}'.strip()


def clear_knx_firewall() -> Tuple[bool, str]:
    run_hidden(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', 'name=KNX_DEBUG_DHCP'])
    run_hidden(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', 'name=KNX_DEBUG_3671'])
    run_hidden(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', 'name=KNX_DHCP_TEMP_67_68'])
    run_hidden(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', 'name=KNX_TEMP_3671'])
    return True, '已清理所有 KNX/DHCP 临时防火墙规则'


def set_adapter_enabled(if_index: int, enable: bool) -> Tuple[bool, str]:
    verb = 'Enable-NetAdapter' if enable else 'Disable-NetAdapter'
    ps = f"{verb} -InterfaceIndex {if_index} -Confirm:$false"
    code, out, err = run_hidden(['powershell', '-NoProfile', '-Command', ps], timeout=10)
    if code == 0:
        return True, ('已启用网卡' if enable else '已禁用网卡')
    return False, err.strip() or out.strip() or '操作失败'


def _parse_ping_reply(out: str, target_ip: str) -> Tuple[bool, str]:
    """严格校验 Windows ping 输出：必须明确由 target_ip 回复且含 TTL=，排除不可达/超时"""
    for line in out.splitlines():
        low = line.lower()
        if any(bad in low for bad in ('unreachable', '无法访问', 'expired', '过期', 'failure', '故障')):
            continue
        if target_ip in line and 'ttl=' in low:
            m = re.search(r'(?:时间|time)\s*([<=]\s*\d+\s*ms)', line, re.IGNORECASE)
            if m:
                return True, m.group(1).replace(' ', '')
            return True, '在线'
    return False, '超时'


def ping_host(ip: str, count: int = 2, timeout_ms: int = 800, source_ip: Optional[str] = None) -> Tuple[bool, str]:
    cmd = ['ping', '-n', str(count), '-w', str(timeout_ms)]
    if source_ip and source_ip != '0.0.0.0':
        cmd += ['-S', source_ip]
    cmd.append(ip)
    code, out, err = run_hidden(cmd, timeout=8)
    ok, _ = _parse_ping_reply(out, ip)
    return (code == 0 and ok), (out.strip() or err.strip())


def ping_host_latency(ip: str, timeout_ms: int = 800, source_ip: Optional[str] = None) -> Tuple[bool, str]:
    """单包快速 Ping（支持指定源 IP，严格校验回复源与 TTL）"""
    cmd = ['ping', '-n', '1', '-w', str(timeout_ms)]
    if source_ip and source_ip != '0.0.0.0':
        cmd += ['-S', source_ip]
    cmd.append(ip)
    code, out, _ = run_hidden(cmd, timeout=4)
    if code == 0:
        return _parse_ping_reply(out, ip)
    return False, '超时'


def backup_path() -> str:
    return os.path.join(get_app_dir(), 'nic_backup.json')


def save_adapter_backup(adapter: Dict) -> Tuple[bool, str]:
    try:
        path = backup_path()
        data = {}
        if os.path.exists(path):
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
        key = str(adapter['ifIndex'])
        data[key] = {
            'Name': adapter.get('Name', ''),
            'ifIndex': adapter['ifIndex'],
            'Dhcp': adapter.get('Dhcp', 'Disabled'),
            'Gateway': adapter.get('Gateway', ''),
            'IPs': adapter.get('IPs', []),
        }
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        return True, f"已备份网卡 [{adapter.get('Name')}] 配置到 nic_backup.json"
    except Exception as e:
        return False, f'备份失败: {e}'


def restore_adapter_backup(if_index: int) -> Tuple[bool, str]:
    path = backup_path()
    if not os.path.exists(path):
        return False, '未找到备份文件 nic_backup.json，请先点击「备份原配置」'
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        rec = data.get(str(if_index))
        if not rec:
            return False, f'备份文件中没有接口索引 {if_index} 的记录'
        if str(rec.get('Dhcp', '')).lower() == 'enabled':
            return set_dhcp(if_index)
        ips = rec.get('IPs', [])
        if not ips:
            return set_dhcp(if_index)
        first = ips[0]
        ok, msg = set_static_ip(
            if_index,
            first['IP'],
            prefix_to_mask(first.get('Prefix', 24)),
            rec.get('Gateway', ''),
        )
        if not ok:
            return False, msg
        for extra in ips[1:]:
            add_secondary_ip(if_index, extra['IP'], prefix_to_mask(extra.get('Prefix', 24)))
        return True, f"已恢复网卡 [{rec.get('Name')}] 原配置 ({', '.join(x['IP'] for x in ips)})"
    except Exception as e:
        return False, f'恢复失败: {e}'
