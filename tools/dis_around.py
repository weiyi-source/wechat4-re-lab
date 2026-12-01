# -*- coding: utf-8 -*-
"""_dis_around.py —— 不依赖 .pdata 边界，直接把某个 RVA 前后反汇编出来

用法：python _dis_around.py 0xA8DEB9 [窗口字节数=192]

做法：从 RVA-64 到 RVA 逐个尝试起解点，选一个"指令边界正好落在目标 RVA 上"的解码，
这样能保证崩溃那条指令显示正确（避免从指令中间开始解出垃圾）。
"""
import os
import sys

import capstone
import pefile

DLL = os.environ.get("WX_DLL") or r"Weixin_4.2.0.53.dll"
IMGBASE = 0x180000000


def rva_to_off(p, rva):
    for s in p.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            d = rva - s.VirtualAddress
            if d < s.SizeOfRawData:
                return s.PointerToRawData + d
    return None


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    rva = int(sys.argv[1], 0)
    win = int(sys.argv[2], 0) if len(sys.argv) > 2 else 192

    p = pefile.PE(DLL, fast_load=True)
    data = open(DLL, "rb").read()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = False

    best = None
    for start in range(rva - 64, rva + 1):
        off = rva_to_off(p, start)
        if off is None:
            continue
        code = data[off:off + win]
        insns = list(md.disasm(code, IMGBASE + start))
        if not insns:
            continue
        # 必须有一条指令的地址正好等于 rva，且没越过 rva+win/2
        hit = any(i.address == IMGBASE + rva for i in insns)
        if not hit:
            continue
        covered = max(i.address + i.size for i in insns) - (IMGBASE + start)
        if covered < win * 0.5:
            continue
        best = (start, insns)
        break

    if not best:
        print("找不到能干净解码到 0x%X 的起解点" % rva)
        return 1

    start, insns = best
    print("=== 从 RVA 0x%X 开始解码（目标 0x%X）===" % (start, rva))
    for i in insns:
        cur = i.address - IMGBASE
        mark = "  <<<< 崩溃点" if cur == rva else ""
        print("  0x%08X  %-24s %s %s%s" %
              (cur, i.bytes.hex(), i.mnemonic, i.op_str, mark))
    return 0


if __name__ == "__main__":
    sys.exit(main())
