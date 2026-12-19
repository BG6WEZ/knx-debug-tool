# -*- coding: utf-8 -*-
"""KNX 远程控制、.knxproj 跨项目自动适配、DPT 编解码与模拟网关端到端测试"""

import io
import os
import socket
import struct
import sys
import threading
import time
import zipfile

import pytest

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from knx_client import (
    APCI_READ,
    APCI_RESPONSE,
    APCI_WRITE,
    CEMI_L_DATA_CON,
    CEMI_L_DATA_IND,
    SVC_CONNECT_REQ,
    SVC_CONNECT_RES,
    SVC_CONNSTATE_REQ,
    SVC_CONNSTATE_RES,
    SVC_DISCONNECT_REQ,
    SVC_DISCONNECT_RES,
    SVC_TUNNELING_ACK,
    SVC_TUNNELING_REQ,
    KnxConnectionManager,
    KnxTelegram,
    build_cemi_group_frame,
    decode_dpt,
    encode_dpt,
    parse_cemi_frame,
    parse_ga_str,
)
from knx_project_parser import (
    KnxProjectPasswordError,
    export_knxproj_to_excel,
    parse_knxproj,
)


# ==================== 构造测试用 .knxproj 工厂 ====================

def _make_sample_knxproj(
    tmp_path,
    filename='sample.knxproj',
    ga_style='ThreeLevel',
    password=None,
):
    """生成涵盖多楼层多网关、开关/调光/场景/窗帘/传感器、DPT留空与纯标志位配对的 .knxproj"""
    proj_xml = f'''<?xml version="1.0" encoding="utf-8"?>
<KNX xmlns="http://knx.org/xml/project/21">
  <Project Id="P-0001">
    <ProjectInformation Name="测试综合项目-{ga_style}" GroupAddressStyle="{ga_style}" LastModified="2026-12-19T08:00:00Z"/>
  </Project>
</KNX>'''

    master_xml = '''<?xml version="1.0" encoding="utf-8"?>
<KNX xmlns="http://knx.org/xml/project/21">
  <MasterData>
    <Manufacturers>
      <Manufacturer Id="M-01C8" Name="TestKNX Corp"/>
    </Manufacturers>
  </MasterData>
</KNX>'''

    hw_xml = '''<?xml version="1.0" encoding="utf-8"?>
<KNX xmlns="http://knx.org/xml/project/21">
  <ManufacturerData>
    <Manufacturer RefId="M-01C8">
      <Hardware>
        <Hardware Id="HW-IP" Name="IP Router" IsIPEnabled="true" IsCoupler="true">
          <Products><Product Id="PROD-IP" Text="KNX IP Router" OrderNumber="IPR-01"/></Products>
          <Hardware2Programs><Hardware2Program Id="H2P-IP"><ApplicationProgramRef RefId="M-01C8_A-0001"/></Hardware2Program></Hardware2Programs>
        </Hardware>
        <Hardware Id="HW-ACT" Name="8路开关调光执行器" IsIPEnabled="false" IsCoupler="false">
          <Products><Product Id="PROD-ACT" Text="Actuator 8CH" OrderNumber="ACT-08"/></Products>
          <Hardware2Programs><Hardware2Program Id="H2P-ACT"><ApplicationProgramRef RefId="M-01C8_A-0002"/></Hardware2Program></Hardware2Programs>
        </Hardware>
      </Hardware>
    </Manufacturer>
  </ManufacturerData>
</KNX>'''

    app_xml = '''<?xml version="1.0" encoding="utf-8"?>
<KNX xmlns="http://knx.org/xml/project/21">
  <ManufacturerData>
    <Manufacturer RefId="M-01C8">
      <ApplicationPrograms>
        <ApplicationProgram Id="M-01C8_A-0002">
          <Static>
            <ComObjectTable>
              <ComObject Id="M-01C8_A-0002_O-1" Number="1" Name="ChA_Cmd" Text="Channel A" FunctionText="Input" ObjectSize="1 Bit" ReadFlag="Disabled" WriteFlag="Enabled" TransmitFlag="Disabled"/>
              <ComObject Id="M-01C8_A-0002_O-2" Number="2" Name="ChA_Fb" Text="Channel A" FunctionText="Output" ObjectSize="1 Bit" ReadFlag="Enabled" WriteFlag="Disabled" TransmitFlag="Enabled"/>
              <ComObject Id="M-01C8_A-0002_O-3" Number="3" Name="ChB_Dim" Text="Channel B" FunctionText="Brightness" ObjectSize="1 Byte" ReadFlag="Disabled" WriteFlag="Enabled" TransmitFlag="Disabled"/>
              <ComObject Id="M-01C8_A-0002_O-4" Number="4" Name="ChB_DimFb" Text="Channel B" FunctionText="Brightness Val" ObjectSize="1 Byte" ReadFlag="Enabled" WriteFlag="Disabled" TransmitFlag="Enabled"/>
              <ComObject Id="M-01C8_A-0002_O-5" Number="5" Name="ChC_Blind" Text="Channel C" FunctionText="Shutter Up/Down" ObjectSize="1 Bit" ReadFlag="Disabled" WriteFlag="Enabled" TransmitFlag="Disabled"/>
              <ComObject Id="M-01C8_A-0002_O-6" Number="6" Name="SceneObj" Text="General" FunctionText="Scene Control" ObjectSize="1 Byte" DatapointType="DPST-18-1" ReadFlag="Disabled" WriteFlag="Enabled" TransmitFlag="Disabled"/>
              <ComObject Id="M-01C8_A-0002_O-7" Number="7" Name="TempObj" Text="Sensor" FunctionText="Room Temp" ObjectSize="2 Bytes" DatapointType="DPST-9-1" ReadFlag="Enabled" WriteFlag="Disabled" TransmitFlag="Enabled"/>
            </ComObjectTable>
            <ComObjectRefs>
              <ComObjectRef Id="M-01C8_A-0002_O-1_R-1" RefId="M-01C8_A-0002_O-1"/>
              <ComObjectRef Id="M-01C8_A-0002_O-2_R-2" RefId="M-01C8_A-0002_O-2"/>
              <ComObjectRef Id="M-01C8_A-0002_O-3_R-3" RefId="M-01C8_A-0002_O-3"/>
              <ComObjectRef Id="M-01C8_A-0002_O-4_R-4" RefId="M-01C8_A-0002_O-4"/>
              <ComObjectRef Id="M-01C8_A-0002_O-5_R-5" RefId="M-01C8_A-0002_O-5"/>
              <ComObjectRef Id="M-01C8_A-0002_O-6_R-6" RefId="M-01C8_A-0002_O-6"/>
              <ComObjectRef Id="M-01C8_A-0002_O-7_R-7" RefId="M-01C8_A-0002_O-7"/>
            </ComObjectRefs>
          </Static>
          <Dynamic>
            <Channel Id="CH-A" Number="A" Name="Channel A">
              <ComObjectRefRef RefId="M-01C8_A-0002_O-1_R-1"/>
              <ComObjectRefRef RefId="M-01C8_A-0002_O-2_R-2"/>
            </Channel>
            <Channel Id="CH-B" Number="B" Name="Channel B">
              <ComObjectRefRef RefId="M-01C8_A-0002_O-3_R-3"/>
              <ComObjectRefRef RefId="M-01C8_A-0002_O-4_R-4"/>
            </Channel>
            <Channel Id="CH-C" Number="C" Name="Channel C">
              <ComObjectRefRef RefId="M-01C8_A-0002_O-5_R-5"/>
            </Channel>
          </Dynamic>
        </ApplicationProgram>
      </ApplicationPrograms>
    </Manufacturer>
  </ManufacturerData>
</KNX>'''

    # 注意：GA-1 与 GA-2 故意使用毫无规律的英文代号且 DPT 留空，验证纯靠执行器通道+标志位配对和 ObjectSize 推导！
    if ga_style == 'TwoLevel':
        ga_xml = '''
        <GroupRanges>
          <GroupRange Id="GR-1" Name="1F照明" RangeStart="1" RangeEnd="2047">
            <GroupAddress Id="P-0001_GA-1" Address="1" Name="Lamp_Alpha"/>
            <GroupAddress Id="P-0001_GA-2" Address="21" Name="Coil_Z9"/>
            <GroupAddress Id="P-0001_GA-3" Address="2" Name="Dim_Main"/>
            <GroupAddress Id="P-0001_GA-4" Address="22" Name="Dim_Echo"/>
          </GroupRange>
          <GroupRange Id="GR-2" Name="2F照明" RangeStart="2048" RangeEnd="4095">
            <GroupAddress Id="P-0001_GA-5" Address="2049" Name="2F窗帘"/>
            <GroupAddress Id="P-0001_GA-6" Address="2050" Name="2F场景"/>
            <GroupAddress Id="P-0001_GA-7" Address="2051" Name="2F温度"/>
          </GroupRange>
        </GroupRanges>'''
    elif ga_style == 'Free':
        ga_xml = '''
        <GroupRanges>
          <GroupRange Id="GR-1" Name="自由分组-主区" RangeStart="1" RangeEnd="100">
            <GroupAddress Id="P-0001_GA-1" Address="10" Name="Lamp_Alpha"/>
            <GroupAddress Id="P-0001_GA-2" Address="11" Name="Coil_Z9"/>
            <GroupAddress Id="P-0001_GA-3" Address="12" Name="Dim_Main"/>
            <GroupAddress Id="P-0001_GA-4" Address="13" Name="Dim_Echo"/>
            <GroupAddress Id="P-0001_GA-5" Address="14" Name="2F窗帘"/>
            <GroupAddress Id="P-0001_GA-6" Address="15" Name="2F场景"/>
            <GroupAddress Id="P-0001_GA-7" Address="16" Name="2F温度"/>
          </GroupRange>
        </GroupRanges>'''
    else:
        ga_xml = '''
        <GroupRanges>
          <GroupRange Id="GR-0" Name="照明控制" RangeStart="1" RangeEnd="2047">
            <GroupRange Id="GR-0-0" Name="1F控制" RangeStart="1" RangeEnd="255">
              <GroupAddress Id="P-0001_GA-1" Address="1" Name="Lamp_Alpha"/>
              <GroupAddress Id="P-0001_GA-2" Address="21" Name="Coil_Z9"/>
              <GroupAddress Id="P-0001_GA-3" Address="2" Name="Dim_Main"/>
              <GroupAddress Id="P-0001_GA-4" Address="22" Name="Dim_Echo"/>
            </GroupRange>
            <GroupRange Id="GR-0-1" Name="2F控制" RangeStart="256" RangeEnd="511">
              <GroupAddress Id="P-0001_GA-5" Address="257" Name="2F窗帘"/>
              <GroupAddress Id="P-0001_GA-6" Address="258" Name="2F场景"/>
              <GroupAddress Id="P-0001_GA-7" Address="259" Name="2F温度"/>
            </GroupRange>
          </GroupRange>
        </GroupRanges>'''

    zero_xml = f'''<?xml version="1.0" encoding="utf-8"?>
<KNX xmlns="http://knx.org/xml/project/21">
  <Project Id="P-0001">
    <Installations>
      <Installation Name="Main">
        <Topology>
          <Area Address="1" Name="主楼">
            <Line Address="1" Name="主楼1F">
              <DeviceInstance Id="D-110" Address="0" Name="1F-IP路由器" ProductRefId="PROD-IP" Hardware2ProgramRefId="H2P-IP" ApplicationProgramLoaded="true">
                <IPConfig Assign="Fixed" IPAddress="172.17.1.214" SubnetMask="255.255.255.0" DefaultGateway="172.17.1.254"/>
              </DeviceInstance>
              <DeviceInstance Id="D-112" Address="2" Name="1F执行器" ProductRefId="PROD-ACT" Hardware2ProgramRefId="H2P-ACT" ApplicationProgramLoaded="true">
                <ComObjectInstanceRefs>
                  <ComObjectInstanceRef RefId="O-1_R-1" Links="GA-1"/>
                  <ComObjectInstanceRef RefId="O-2_R-2" Links="GA-2"/>
                  <ComObjectInstanceRef RefId="O-3_R-3" Links="GA-3"/>
                  <ComObjectInstanceRef RefId="O-4_R-4" Links="GA-4"/>
                </ComObjectInstanceRefs>
              </DeviceInstance>
            </Line>
            <Line Address="2" Name="主楼2F">
              <DeviceInstance Id="D-120" Address="0" Name="2F-IP路由器" ProductRefId="PROD-IP" Hardware2ProgramRefId="H2P-IP" ApplicationProgramLoaded="true">
                <IPConfig Assign="Fixed" IPAddress="172.17.2.214" SubnetMask="255.255.255.0" DefaultGateway="172.17.2.254"/>
              </DeviceInstance>
              <DeviceInstance Id="D-122" Address="2" Name="2F执行器" ProductRefId="PROD-ACT" Hardware2ProgramRefId="H2P-ACT" ApplicationProgramLoaded="true">
                <ComObjectInstanceRefs>
                  <ComObjectInstanceRef RefId="O-5_R-5" Links="GA-5"/>
                  <ComObjectInstanceRef RefId="O-6_R-6" Links="GA-6"/>
                  <ComObjectInstanceRef RefId="O-7_R-7" Links="GA-7"/>
                </ComObjectInstanceRefs>
              </DeviceInstance>
            </Line>
          </Area>
        </Topology>
        <GroupAddresses>{ga_xml}</GroupAddresses>
      </Installation>
    </Installations>
  </Project>
</KNX>'''

    out_path = os.path.join(str(tmp_path), filename)
    with zipfile.ZipFile(out_path, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('knx_master.xml', master_xml)
        z.writestr('M-01C8/Hardware.xml', hw_xml)
        z.writestr('M-01C8/M-01C8_A-0002.xml', app_xml)
        if password is None:
            z.writestr('P-0001/project.xml', proj_xml)
            z.writestr('P-0001/0.xml', zero_xml)
        else:
            # 模拟密码保护的内部 P-0001.zip (ZipCrypto)
            inner_buf = io.BytesIO()
            with zipfile.ZipFile(inner_buf, 'w', zipfile.ZIP_DEFLATED) as iz:
                iz.writestr('project.xml', proj_xml)
                iz.writestr('0.xml', zero_xml)
            # 用标准 ZipCrypto 加密内部条目（纯 Python ZipCrypto 加密器用于测试）
            z.writestr('P-0001.zip', _zipcrypto_encrypt_zip(
                {'project.xml': proj_xml.encode('utf-8'), '0.xml': zero_xml.encode('utf-8')},
                password,
            ))
    return out_path


def _zipcrypto_encrypt_zip(entries: dict, password: str) -> bytes:
    """构造标准 ZipCrypto 加密的 ZIP 字节流用于测试密码保护的 .knxproj"""
    import zlib as _zlib

    crc_table = []
    for n in range(256):
        c = n
        for _ in range(8):
            c = (0xEDB88320 ^ (c >> 1)) if (c & 1) else (c >> 1)
        crc_table.append(c)

    def _crc32_byte(crc, b):
        return (crc >> 8) ^ crc_table[(crc ^ b) & 0xFF]

    def encrypt_bytes(plain: bytes, crc: int, pwd: bytes) -> bytes:
        k0, k1, k2 = 0x12345678, 0x23456789, 0x34567890

        def update(ch):
            nonlocal k0, k1, k2
            k0 = _crc32_byte(k0, ch)
            k1 = ((k1 + (k0 & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
            k2 = _crc32_byte(k2, (k1 >> 24) & 0xFF)

        def decrypt_byte():
            t = (k2 | 2) & 0xFFFF
            return ((t * (t ^ 1)) >> 8) & 0xFF

        for b in pwd:
            update(b)
        header = bytes([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, (crc >> 24) & 0xFF])
        out = bytearray()
        for b in header + plain:
            t = decrypt_byte()
            update(b)
            out.append(b ^ t)
        return bytes(out)

    pwd_bytes = password.encode('utf-8')
    out = io.BytesIO()
    central = []
    for name, data in entries.items():
        name_b = name.encode('utf-8')
        crc = _zlib.crc32(data) & 0xFFFFFFFF
        enc = encrypt_bytes(data, crc, pwd_bytes)
        offset = out.tell()
        # Local file header (flag bit 0 = encrypted, method 0 = stored)
        out.write(struct.pack('<IHHHHHIIIHH', 0x04034B50, 20, 0x0001, 0, 0, 0, crc, len(enc), len(data), len(name_b), 0))
        out.write(name_b)
        out.write(enc)
        central.append((name_b, crc, len(enc), len(data), offset))

    cd_start = out.tell()
    for name_b, crc, clen, ulen, offset in central:
        out.write(struct.pack('<IHHHHHHIIIHHHHHII', 0x02014B50, 20, 20, 0x0001, 0, 0, 0, crc, clen, ulen, len(name_b), 0, 0, 0, 0, 0, offset))
        out.write(name_b)
    cd_size = out.tell() - cd_start
    out.write(struct.pack('<IHHHHIIH', 0x06054B50, 0, 0, len(central), len(central), cd_size, cd_start, 0))
    return out.getvalue()


# ==================== 1. DPT 编解码 & cEMI 测试 ====================

def test_dpt_codecs_all_types():
    # DPT 1.001 Switch
    assert encode_dpt('1.001', 1)[:2] == (1, b'')
    assert encode_dpt('1.001', 0)[:2] == (0, b'')
    assert decode_dpt('1.001', 1, b'') == (True, '开 (1)')
    assert decode_dpt('1.001', 0, b'') == (False, '关 (0)')

    # DPT 1.008 Blind
    assert encode_dpt('1.008', 0) == (0, b'', '升 (0)')
    assert encode_dpt('1.008', 1) == (1, b'', '降 (1)')
    assert decode_dpt('1.008', 1, b'') == (True, '降 (1)')

    # DPT 5.001 Percentage
    low6, raw, disp = encode_dpt('5.001', 50)
    assert low6 == 0 and raw == bytes([128])
    val, dec_disp = decode_dpt('5.001', 0, raw)
    assert val == 50 and '50%' in dec_disp
    assert encode_dpt('5.001', 100)[1] == bytes([255])
    assert encode_dpt('5.001', 0)[1] == bytes([0])

    # DPT 17.001 & 18.001 Scene (0~63 偏移自动处理)
    assert encode_dpt('17.001', 1)[1] == bytes([0x00])
    assert encode_dpt('17.001', 64)[1] == bytes([0x3F])
    assert decode_dpt('17.001', 0, bytes([0x00]))[0] == 1

    assert encode_dpt('18.001', 1)[1] == bytes([0x00])
    assert encode_dpt('18.001', {'scene': 5, 'learn': True})[1] == bytes([0x84])
    sc_val, sc_disp = decode_dpt('18.001', 0, bytes([0x84]))
    assert sc_val == {'scene': 5, 'learn': True} and '学习场景 5' in sc_disp

    # DPT 9.001 KNX 2-byte float (正/负温度)
    _, t_pos, _ = encode_dpt('9.001', 23.5)
    assert abs(decode_dpt('9.001', 0, t_pos)[0] - 23.5) < 0.05
    _, t_neg, _ = encode_dpt('9.001', -5.2)
    assert abs(decode_dpt('9.001', 0, t_neg)[0] - (-5.2)) < 0.05


def test_cemi_build_and_parse_roundtrip():
    # 短帧 Write (1.001)
    ga_int = parse_ga_str('0/2/15')
    cemi = build_cemi_group_frame(ga_int, APCI_WRITE, apci_low6=1, msg_code=CEMI_L_DATA_IND)
    parsed = parse_cemi_frame(cemi, 'ThreeLevel')
    assert parsed['dst_ga'] == '0/2/15'
    assert parsed['apci'] == 'Write'
    assert parsed['apci_low6'] == 1
    assert parsed['extra_bytes'] == b''

    # 长帧 Write (5.001) + 带 2 字节 Additional Info
    cemi_long = build_cemi_group_frame(ga_int, APCI_WRITE, extra_bytes=bytes([0x80]), msg_code=CEMI_L_DATA_IND)
    cemi_with_add = bytes([cemi_long[0], 0x02, 0xAA, 0xBB]) + cemi_long[2:]
    parsed2 = parse_cemi_frame(cemi_with_add, 'ThreeLevel')
    assert parsed2['extra_bytes'] == bytes([0x80])

    # Read 帧
    cemi_read = build_cemi_group_frame(parse_ga_str('1/500'), APCI_READ, msg_code=CEMI_L_DATA_IND)
    parsed3 = parse_cemi_frame(cemi_read, 'TwoLevel')
    assert parsed3['dst_ga'] == '1/500'
    assert parsed3['apci'] == 'Read'


# ==================== 2. 跨项目 .knxproj 自动适配测试 ====================

def test_knxproj_auto_adaptation_three_level(tmp_path):
    knx_path = _make_sample_knxproj(tmp_path, 'three.knxproj', ga_style='ThreeLevel')
    parsed = parse_knxproj(knx_path)

    assert parsed['ga_style'] == 'ThreeLevel'
    assert len(parsed['ip_routers']) == 2
    assert len(parsed['group_tree']) == 1
    assert len(parsed['group_tree'][0]['children']) == 2  # 1F控制, 2F控制

    cps = {cp['name']: cp for cp in parsed['control_points']}
    # 验证 1：纯靠执行器通道 + Write/Read+Transmit 标志位自动合二为一配对（不靠猜名字！）
    assert 'Lamp_Alpha' in cps
    assert 'Coil_Z9' not in cps  # 反馈地址已自动合并进 Lamp_Alpha 卡片
    lamp = cps['Lamp_Alpha']
    assert lamp['paired'] is True
    assert lamp['ctrl_ga'] == '0/0/1'
    assert lamp['fb_ga'] == '0/0/21'
    assert lamp['dpt_code'] == '1.001' and lamp['dpt_inferred'] is True  # 从 1 Bit ObjectSize 推导
    assert lamp['kind'] == 'switch'
    assert lamp['target_gw_ip'] == '172.17.1.214'  # 自动路由到 1F 路由器

    # 验证 2：调光 5.001 自动推导 + 控制/反馈自动配对
    dim = cps['Dim_Main']
    assert dim['paired'] is True
    assert dim['ctrl_ga'] == '0/0/2'
    assert dim['fb_ga'] == '0/0/22'
    assert dim['dpt_code'] == '5.001'
    assert dim['kind'] == 'dimmer'
    assert dim['target_gw_ip'] == '172.17.1.214'

    # 验证 3：2F 窗帘(1.008推导)、场景(18.001)、温度(9.001) 自动路由到 2F 路由器
    blind = cps['2F窗帘']
    assert blind['kind'] == 'blind' and blind['dpt_code'] == '1.008'
    assert blind['target_gw_ip'] == '172.17.2.214'

    scene = cps['2F场景']
    assert scene['kind'] == 'scene' and scene['dpt_code'] == '18.001'
    assert scene['target_gw_ip'] == '172.17.2.214'

    temp = cps['2F温度']
    assert temp['kind'] == 'sensor' and temp['readonly'] is True and temp['dpt_code'] == '9.001'
    assert temp['target_gw_ip'] == '172.17.2.214'

    # 验证 4：Excel 导出完全向后兼容
    out_xlsx = os.path.join(str(tmp_path), 'out.xlsx')
    export_knxproj_to_excel(parsed, out_xlsx)
    assert os.path.isfile(out_xlsx) and os.path.getsize(out_xlsx) > 3000


def test_knxproj_two_level_and_free_styles(tmp_path):
    p2 = parse_knxproj(_make_sample_knxproj(tmp_path, 'two.knxproj', ga_style='TwoLevel'))
    assert p2['ga_style'] == 'TwoLevel'
    cps2 = {cp['name']: cp for cp in p2['control_points']}
    assert cps2['Lamp_Alpha']['ctrl_ga'] == '0/1'
    assert cps2['Lamp_Alpha']['fb_ga'] == '0/21'
    assert cps2['2F窗帘']['ctrl_ga'] == '1/1'

    pf = parse_knxproj(_make_sample_knxproj(tmp_path, 'free.knxproj', ga_style='Free'))
    assert pf['ga_style'] == 'Free'
    cpsf = {cp['name']: cp for cp in pf['control_points']}
    assert cpsf['Lamp_Alpha']['ctrl_ga'] == '10'
    assert cpsf['Lamp_Alpha']['fb_ga'] == '11'


def test_knxproj_password_protected(tmp_path):
    enc_path = _make_sample_knxproj(tmp_path, 'secret.knxproj', password='MyETS#2026')
    with pytest.raises(KnxProjectPasswordError):
        parse_knxproj(enc_path)
    with pytest.raises(KnxProjectPasswordError):
        parse_knxproj(enc_path, password='wrong-password')
    parsed = parse_knxproj(enc_path, password='MyETS#2026')
    assert len(parsed['control_points']) == 5


# ==================== 3. 模拟本地 KNXnet/IP 网关端到端测试 ====================

class MockKnxGatewayServer:
    """本地 UDP 模拟 KNXnet/IP Tunneling 网关，支持握手、ACK、反馈回显与限流计时记录"""

    def __init__(self, ctrl_to_fb=None):
        self.ctrl_to_fb = ctrl_to_fb or {'0/0/1': '0/0/21'}
        self.state_store = {}
        self.connect_count = 0
        self.disconnect_count = 0
        self.write_timestamps = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(('127.0.0.1', 0))
        self.port = self.sock.getsockname()[1]
        self.sock.settimeout(0.2)
        self._stop = threading.Event()
        self._srv_seq = 0
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self._thread.start()

    def stop(self):
        self._stop.set()
        self._thread.join(timeout=2)
        self.sock.close()

    def _run(self):
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 6:
                continue
            svc = struct.unpack('!H', data[2:4])[0]
            if svc == SVC_CONNECT_REQ:
                self.connect_count += 1
                hpai = struct.pack('!BB4sH', 8, 0x01, socket.inet_aton('127.0.0.1'), self.port)
                crd = struct.pack('!BBH', 4, 0x04, 0x110A)  # 1.1.10
                body = struct.pack('!BB', 7, 0x00) + hpai + crd
                self.sock.sendto(struct.pack('!BBHH', 6, 0x10, SVC_CONNECT_RES, 6 + len(body)) + body, addr)
            elif svc == SVC_CONNSTATE_REQ:
                ch = data[6]
                body = struct.pack('!BB', ch, 0x00)
                self.sock.sendto(struct.pack('!BBHH', 6, 0x10, SVC_CONNSTATE_RES, 6 + len(body)) + body, addr)
            elif svc == SVC_DISCONNECT_REQ:
                self.disconnect_count += 1
                ch = data[6]
                body = struct.pack('!BB', ch, 0x00)
                self.sock.sendto(struct.pack('!BBHH', 6, 0x10, SVC_DISCONNECT_RES, 6 + len(body)) + body, addr)
            elif svc == SVC_TUNNELING_REQ and len(data) >= 10:
                ch, seq = data[7], data[8]
                # 1. 回复 TUNNELING_ACK
                ack = struct.pack('!BBHHBBBB', 6, 0x10, SVC_TUNNELING_ACK, 10, 4, ch, seq, 0x00)
                self.sock.sendto(ack, addr)

                cemi = data[10:]
                parsed = parse_cemi_frame(cemi, 'ThreeLevel')
                if not parsed:
                    continue
                if parsed['apci'] == 'Write':
                    self.write_timestamps.append(time.monotonic())
                    dst = parsed['dst_ga']
                    self.state_store[dst] = (parsed['apci_low6'], parsed['extra_bytes'])
                    # 2. 模拟执行器在反馈地址上主动上报状态 (L_Data.ind)
                    fb_ga = self.ctrl_to_fb.get(dst)
                    if fb_ga:
                        self.state_store[fb_ga] = (parsed['apci_low6'], parsed['extra_bytes'])
                        fb_cemi = build_cemi_group_frame(
                            parse_ga_str(fb_ga), APCI_WRITE,
                            apci_low6=parsed['apci_low6'], extra_bytes=parsed['extra_bytes'],
                            msg_code=CEMI_L_DATA_IND, src_addr_int=0x1102,
                        )
                        hdr = struct.pack('!BBBB', 4, ch, self._srv_seq, 0)
                        self._srv_seq = (self._srv_seq + 1) & 0xFF
                        pkt = struct.pack('!BBHH', 6, 0x10, SVC_TUNNELING_REQ, 6 + 4 + len(fb_cemi)) + hdr + fb_cemi
                        self.sock.sendto(pkt, addr)
                elif parsed['apci'] == 'Read':
                    dst = parsed['dst_ga']
                    low6, extra = self.state_store.get(dst, (1, b''))
                    resp_cemi = build_cemi_group_frame(
                        parse_ga_str(dst), APCI_RESPONSE,
                        apci_low6=low6, extra_bytes=extra,
                        msg_code=CEMI_L_DATA_IND, src_addr_int=0x1102,
                    )
                    hdr = struct.pack('!BBBB', 4, ch, self._srv_seq, 0)
                    self._srv_seq = (self._srv_seq + 1) & 0xFF
                    pkt = struct.pack('!BBHH', 6, 0x10, SVC_TUNNELING_REQ, 6 + 4 + len(resp_cemi)) + hdr + resp_cemi
                    self.sock.sendto(pkt, addr)


def test_tunnel_e2e_safe_mode_feedback_and_rate_limit():
    srv = MockKnxGatewayServer(ctrl_to_fb={'0/0/1': '0/0/21'})
    srv.start()
    received = []

    mgr = KnxConnectionManager(
        local_ip_resolver=lambda _ip: '127.0.0.1',
        on_telegram=lambda tg: received.append(tg),
    )
    mgr.gateway_port = srv.port
    mgr.set_rate_limit(60)
    try:
        # 1. 默认安全模式拦截 Write，放行 Read
        assert mgr.safe_mode is True
        ok_w, msg_w = mgr.group_write('0/0/1', '1.001', 1, target_gw_ip='127.0.0.1')
        assert ok_w is False and '安全模式' in msg_w

        ok_r, _ = mgr.group_read('0/0/21', '1.001', target_gw_ip='127.0.0.1')
        assert ok_r is True
        time.sleep(0.25)
        assert any(t.direction == 'RX' and t.dst_ga == '0/0/21' and t.apci == 'Response' for t in received)

        # 2. 解锁安全模式 -> 发送开关控制 -> 收到 0/0/21 反馈报文
        mgr.safe_mode = False
        received.clear()
        ok_w2, _ = mgr.group_write('0/0/1', '1.001', 1, target_gw_ip='127.0.0.1')
        assert ok_w2 is True
        time.sleep(0.25)
        fb_msgs = [t for t in received if t.direction == 'RX' and t.dst_ga == '0/0/21']
        assert len(fb_msgs) == 1
        assert fb_msgs[0].apci_low6 == 1

        # 3. 9600bps 限流队列验证：连发 4 帧，间隔应 >= 60ms
        srv.write_timestamps.clear()
        for v in (0, 1, 0, 1):
            mgr.group_write('0/0/1', '1.001', v, target_gw_ip='127.0.0.1')
        time.sleep(0.55)
        assert len(srv.write_timestamps) == 4
        span = srv.write_timestamps[-1] - srv.write_timestamps[0]
        assert span >= 0.16, f'限流队列未生效，4帧总耗时仅 {span:.3f}s'

        # 4. 隧道长连接复用：全程仅建立 1 条隧道
        assert srv.connect_count == 1
    finally:
        mgr.disconnect_all()
        time.sleep(0.1)
        assert srv.disconnect_count == 1
        srv.stop()


# ==================== 4. Tkinter 页签 5 UI 冒烟与实时状态联动测试 ====================

def test_control_panel_ui_and_live_feedback(tmp_path):
    import tkinter as tk
    from knx_control_panel import KnxControlPanel

    knx_path = _make_sample_knxproj(tmp_path, 'ui_test.knxproj', ga_style='ThreeLevel')
    parsed = parse_knxproj(knx_path)

    root = tk.Tk()
    root.withdraw()
    try:
        panel = KnxControlPanel(
            root,
            root=root,
            log_cb=lambda _m: None,
            local_ip_resolver=lambda _ip: '127.0.0.1',
            on_import_request=lambda: None,
        )
        panel.pack(fill='both', expand=True)
        panel.load_parsed_project(parsed)
        root.update()

        # 验证导航树与全部 5 张卡片已渲染
        assert len(panel.control_points) == 5
        assert '0/0/21' in panel._card_updaters  # Lamp_Alpha 监听其自动配对的反馈地址 0/0/21

        # 模拟总线收到 0/0/21 = 1 的实时反馈报文
        tg = KnxTelegram(
            timestamp='12:00:00.123',
            direction='RX',
            gateway_ip='172.17.1.214',
            src_addr='1.1.2',
            dst_ga='0/0/21',
            dst_addr_int=21,
            apci='Write',
            apci_low6=1,
            extra_bytes=b'',
            raw_hex='01',
        )
        panel._handle_telegram_bg(tg)
        root.update()

        assert panel.ga_states['0/0/21']['value'] is True
        assert panel.ga_states['0/0/21']['display'] == '开 (1)'
        assert len(panel.mon_tree.get_children()) == 1
        row_vals = panel.mon_tree.item(panel.mon_tree.get_children()[0], 'values')
        assert row_vals[4] == '0/0/21'
        assert row_vals[5] == 'Coil_Z9'
        assert row_vals[7] == '开 (1)'

        panel.shutdown()
    finally:
        root.destroy()
