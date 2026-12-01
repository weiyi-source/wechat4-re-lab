# -*- coding: utf-8 -*-
"""t_delay.py —— 解析 Weixin.dll 延迟导入表，拿到 Ole*Clipboard 的 IAT 槽 RVA"""
import os
import sys

import pefile

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
HERE = os.path.dirname(os.path.abspath(__file__))
# 目标 DLL：优先 argv[1]，其次环境变量 WX_DLL，最后本目录同名文件（仓库不含二进制）
DLL = (sys.argv[1] if len(sys.argv) > 1 else
       os.environ.get("WX_DLL") or os.path.join(HERE, "Weixin_4.2.0.53.dll"))
if not os.path.exists(DLL):
    sys.exit("用法: python delay_imports.py <Weixin.dll>   （或设置环境变量 WX_DLL）")

p = pefile.PE(DLL, fast_load=True)
p.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"]])

targets = {"OleGetClipboard", "OleSetClipboard", "OleFlushClipboard", "OleIsCurrentClipboard",
           "OleInitialize", "OleUninitialize"}
for e in getattr(p, "DIRECTORY_ENTRY_DELAY_IMPORT", []) or []:
    dll = e.dll.decode("latin1") if isinstance(e.dll, bytes) else str(e.dll)
    if "ole32" not in dll.lower():
        continue
    st = e.struct
    print("dll=%s pIAT=0x%X pINT=0x%X szName=0x%X" % (
        dll, st.pIAT, st.pINT, st.szName))
    for i, imp in enumerate(e.imports):
        name = imp.name.decode("latin1") if imp.name else None
        if name in targets:
            slot = st.pIAT + i * 8
            print("  %-22s index=%-3d slot_rva=0x%X" % (name, i, slot))
