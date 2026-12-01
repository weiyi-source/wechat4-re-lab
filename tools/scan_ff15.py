# -*- coding: utf-8 -*-
"""t_ff15.py —— 扫 `call qword ptr [rip+disp]`(FF 15) 找对 OLE 剪贴板 IAT 槽的间接调用"""
import os
import sys

import numpy as np
import pefile

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
HERE = os.path.dirname(os.path.abspath(__file__))
# 目标 DLL：优先 argv[1]，其次环境变量 WX_DLL，最后本目录同名文件（仓库不含二进制）
DLL = (sys.argv[1] if len(sys.argv) > 1 else
       os.environ.get("WX_DLL") or os.path.join(HERE, "Weixin_4.2.0.53.dll"))
if not os.path.exists(DLL):
    sys.exit("用法: python scan_ff15.py <Weixin.dll>   （或设置环境变量 WX_DLL）")
SLOTS = {
    0xBB6A000: "OleGetClipboard",
    0xBB6A018: "OleSetClipboard",
    0xBB69FF8: "OleFlushClipboard",
    0xBB6A010: "OleIsCurrentClipboard",
    0xBB6A008: "OleInitialize",
}

p = pefile.PE(DLL, fast_load=True)
data = open(DLL, "rb").read()
text = None
for s in p.sections:
    if s.Name.rstrip(b"\x00") == b".text":
        text = s
buf = np.frombuffer(data[text.PointerToRawData:text.PointerToRawData + text.SizeOfRawData], dtype=np.uint8)
base = int(text.VirtualAddress)

hits = []
for op in (b"\x15",):   # FF 15 / call [rip+disp]
    cand = np.nonzero((buf[:-1] == 0xFF) & (buf[1:] == 0x15))[0]
    print("FF15 候选:", len(cand))
    for off in cand:
        if off + 6 > len(buf):
            continue
        disp = int(np.frombuffer(buf[off + 2:off + 6].tobytes(), dtype=np.int32)[0])
        target = base + int(off) + 6 + disp
        if target in SLOTS:
            hits.append((base + int(off), SLOTS[target], target))

# 也扫 FF 25 (jmp [rip+disp]) 以防是跳转形式
cand = np.nonzero((buf[:-1] == 0xFF) & (buf[1:] == 0x25))[0]
for off in cand:
    if off + 6 > len(buf):
        continue
    disp = int(np.frombuffer(buf[off + 2:off + 6].tobytes(), dtype=np.int32)[0])
    target = base + int(off) + 6 + disp
    if target in SLOTS:
        hits.append((base + int(off), SLOTS[target], target))

print("命中:", len(hits))
for rva, name, slot in hits:
    print("  call %-20s @ rva=0x%X (slot 0x%X)" % (name, rva, slot))
