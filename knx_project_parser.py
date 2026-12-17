# -*- coding: utf-8 -*-
"""通用 ETS5/ETS6 .knxproj 工程文件解析与 Excel 点表导出模块"""

import base64
import xml.etree.ElementTree as ET
import zipfile
from collections import defaultdict
from typing import Dict, List, Optional, Tuple

import openpyxl
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter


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
        '1.008': '升降/窗帘 (1bit: 0=升, 1=降)',
        '1.009': '开合 (1bit: 0=开, 1=关)',
        '3.007': '相对调光 (4bit)',
        '5.001': '百分比/调光 (1Byte: 0~255映射0%~100%)',
        '9.001': '温度 (2Byte浮点, °C)',
        '9.004': '照度 (2Byte浮点, Lux)',
        '17.001': '场景号 (1Byte: 0~63对应场景1~64)',
        '18.001': '场景控制 (1Byte: 0~63调用场景1~64; bit7=1为学习)',
    }
    return code, desc_map.get(code, first)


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


def parse_knxproj(knxproj_path: str) -> Dict:
    """
    通用解析任意未加密的 ETS5/ETS6 .knxproj 文件。
    返回结构化字典：project_info, manufacturers, ip_routers, devices, group_addresses, role_counts
    """
    with zipfile.ZipFile(knxproj_path, 'r') as z:
        names = z.namelist()

        # Check password-protected inner zip (ETS5/6 protected project has P-XXXX.zip)
        proj_zips = [n for n in names if n.startswith('P-') and n.endswith('.zip')]
        zero_files = [n for n in names if n.startswith('P-') and n.endswith('/0.xml')]
        if not zero_files:
            if proj_zips:
                raise ValueError('该 .knxproj 项目文件设置了 ETS 密码保护，请先在 ETS 中导出无密码版本。')
            raise ValueError('未在 .knxproj 压缩包中找到 P-XXXX/0.xml，文件可能已损坏或格式不支持。')

        zero_path = zero_files[0]
        proj_prefix = zero_path.split('/')[0]
        proj_xml_path = f'{proj_prefix}/project.xml'

        # 1. Project info
        proj_info = {'Name': proj_prefix, 'GroupAddressStyle': 'ThreeLevel'}
        if proj_xml_path in names:
            pxml = ET.fromstring(z.read(proj_xml_path))
            for elem in pxml.iter():
                if _strip_ns(elem.tag) == 'ProjectInformation':
                    proj_info.update(elem.attrib)
                    break
        ga_style = proj_info.get('GroupAddressStyle', 'ThreeLevel')

        # 2. Manufacturers from knx_master.xml
        mfr_map = {}
        if 'knx_master.xml' in names:
            mxml = ET.fromstring(z.read('knx_master.xml'))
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

        # 4. ComObject metadata from M-*/M-*_A-*.xml (optional, best-effort)
        comobj_meta = {}
        app_files = [n for n in names if '/M-' in n and '_A-' in n and n.endswith('.xml')]
        for af in app_files:
            app_id = af.split('/')[-1][:-4]
            try:
                axml = ET.fromstring(z.read(af))
            except Exception:
                continue
            objs = {}
            for elem in axml.iter():
                t = _strip_ns(elem.tag)
                if t == 'ComObject':
                    oid = elem.attrib.get('Id', '')
                    objs[oid] = {
                        'text': elem.attrib.get('Text', ''),
                        'func': elem.attrib.get('FunctionText', ''),
                        'dpt': elem.attrib.get('DatapointType', ''),
                        'read': elem.attrib.get('ReadFlag', ''),
                        'write': elem.attrib.get('WriteFlag', ''),
                        'transmit': elem.attrib.get('TransmitFlag', ''),
                    }
                elif t == 'ComObjectRef':
                    rid = elem.attrib.get('Id', '')
                    base = dict(objs.get(elem.attrib.get('RefId', ''), {}))
                    for k_xml, k_d in [
                        ('Text', 'text'), ('FunctionText', 'func'), ('DatapointType', 'dpt'),
                        ('ReadFlag', 'read'), ('WriteFlag', 'write'), ('TransmitFlag', 'transmit'),
                    ]:
                        if elem.attrib.get(k_xml):
                            base[k_d] = elem.attrib[k_xml]
                    suffix = rid[len(app_id) + 1:] if rid.startswith(app_id + '_') else rid
                    comobj_meta[(app_id, suffix)] = base

        # 5. Parse 0.xml
        zero_xml = ET.fromstring(z.read(zero_path))

        # 5a. GroupAddresses
        group_addresses = []
        ga_by_id = {}

        def walk_ga(elem, main_gr='', mid_gr=''):
            for child in elem:
                t = _strip_ns(child.tag)
                if t == 'GroupRange':
                    name = child.attrib.get('Name', '')
                    rs = int(child.attrib.get('RangeStart', '0'))
                    if not main_gr:
                        m_num = (rs >> 11) & 0x1F
                        walk_ga(child, f'{m_num} - {name}', '')
                    else:
                        m_num = (rs >> 11) & 0x1F
                        mid_num = (rs >> 8) & 0x07
                        walk_ga(child, main_gr, f'{m_num}/{mid_num} - {name}')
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
                        'name': child.attrib.get('Name', ''),
                        'desc': child.attrib.get('Description', ''),
                        'comment': child.attrib.get('Comment', ''),
                        'dpt_raw': dpt_raw,
                        'dpt_code': dpt_code,
                        'dpt_desc': dpt_desc,
                        'links': [],
                    }
                    group_addresses.append(ga)
                    ga_by_id[short_id] = ga
                    ga_by_id[ga_id] = ga
                else:
                    walk_ga(child, main_gr, mid_gr)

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
                                            if _strip_ns(coir.tag) != 'ComObjectInstanceRef':
                                                continue
                                            links_str = coir.attrib.get('Links', '').strip()
                                            if not links_str:
                                                continue
                                            co_ref = coir.attrib.get('RefId', '')
                                            co_desc = coir.attrib.get('Description', '')
                                            meta = comobj_meta.get((app_id, co_ref), {})
                                            co_label = co_desc or meta.get('func') or meta.get('text') or co_ref
                                            co_dpt = coir.attrib.get('DatapointType', '') or meta.get('dpt', '')
                                            for ga_ref in links_str.split():
                                                ga = ga_by_id.get(ga_ref)
                                                if ga:
                                                    if not ga['dpt_code'] and co_dpt:
                                                        c, d = format_dpt(co_dpt)
                                                        ga['dpt_code'] = c
                                                        ga['dpt_desc'] = d
                                                    ga['links'].append({
                                                        'phys': phys_addr,
                                                        'line_name': l_name,
                                                        'hw_name': hw_name,
                                                        'co_label': co_label,
                                                    })

                                is_ip = pinfo.get('is_ip', False) or bool(ip_cfg)
                                dev_rec = {
                                    'area': f'{a_addr} - {a_name}',
                                    'line_num': int(l_addr) if l_addr.isdigit() else 999,
                                    'dev_num': int(d_addr) if d_addr.isdigit() else 999,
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

        ip_routers.sort(key=lambda x: (x['line_num'], x['dev_num']))
        all_devices.sort(key=lambda x: (x['line_num'], x['dev_num']))
        group_addresses.sort(key=lambda x: x['addr_int'])

        role_counts = defaultdict(int)
        for ga in group_addresses:
            name = ga['name']
            if ga['dpt_code'] in ('18.001', '17.001'):
                ga['role'] = '场景控制'
            elif '反馈' in name or '状态' in name or any('反馈' in lk['co_label'] or 'Status' in lk['co_label'] for lk in ga['links']):
                ga['role'] = '状态反馈(只读/监听)'
            elif ga['dpt_code'] in ('5.001', '3.007'):
                ga['role'] = '调光控制'
            else:
                ga['role'] = '开关/控制(下发)'
            role_counts[ga['role']] += 1

        return {
            'project_info': proj_info,
            'ga_style': ga_style,
            'manufacturers': [f'{m} ({mfr_map.get(m, m)})' for m in sorted(used_mfrs)],
            'ip_routers': ip_routers,
            'devices': all_devices,
            'group_addresses': group_addresses,
            'role_counts': dict(role_counts),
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
