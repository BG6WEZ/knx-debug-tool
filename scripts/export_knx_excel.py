#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
命令行版 ETS5/ETS6 .knxproj 工程解析与 Excel 点表导出工具。

用法示例：
    python scripts/export_knx_excel.py path/to/project.knxproj
    python scripts/export_knx_excel.py path/to/project.knxproj -o output.xlsx
"""

import argparse
import os
import sys

# 允许从任意工作目录运行脚本时导入根目录模块
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from knx_project_parser import export_knxproj_to_excel, parse_knxproj


def main() -> int:
    parser = argparse.ArgumentParser(
        description='通用解析未加密 ETS5/ETS6 .knxproj 工程文件并导出 4 Sheet 规范点表 Excel'
    )
    parser.add_argument('knxproj', help='输入的 .knxproj 文件路径')
    parser.add_argument(
        '-o', '--output',
        help='输出的 .xlsx 文件路径（默认与输入文件同目录，命名为 <项目名>-KNX对接点表与网关配置.xlsx）',
    )
    args = parser.parse_args()

    knxproj_path = os.path.abspath(args.knxproj)
    if not os.path.isfile(knxproj_path):
        print(f'[错误] 找不到文件: {knxproj_path}', file=sys.stderr)
        return 1

    try:
        parsed = parse_knxproj(knxproj_path)
    except Exception as e:
        print(f'[错误] 解析 .knxproj 失败: {e}', file=sys.stderr)
        return 1

    project_name = parsed['project_info'].get('Name') or os.path.splitext(os.path.basename(knxproj_path))[0]
    if args.output:
        out_xlsx = os.path.abspath(args.output)
    else:
        out_dir = os.path.dirname(knxproj_path)
        out_xlsx = os.path.join(out_dir, f'{project_name}-KNX对接点表与网关配置.xlsx')

    os.makedirs(os.path.dirname(out_xlsx), exist_ok=True)
    export_knxproj_to_excel(parsed, out_xlsx)

    print(f'[完成] 项目名称: {project_name}')
    print(f'       IP 网关 : {len(parsed["ip_routers"])} 台')
    print(f'       总设备  : {len(parsed["devices"])} 台')
    print(f'       群组地址: {len(parsed["group_addresses"])} 个')
    print(f'       输出文件: {out_xlsx}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
