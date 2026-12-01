# -*- coding: utf-8 -*-
"""_memindex.py —— 按 .pdata 函数边界逐函数反汇编，建「内存操作数」索引

为什么：byte-pattern 扫描会漏 disp8 编码（≤0x7F），而且分不清栈访问；
只有真正逐指令解码才能可靠回答「谁读了消息对象的 +0x180 正文」。

产物：_cache_memindex.pkl
  {
    "watch": {disp: [(func_rva, insn_rva), ...]},      # 只收录关注列表里的位移
    "func_disp": {func_rva: set(disp, ...)},           # 每个函数碰到的关注位移
    "funcs": (begins, ends)                            # 供后续查询
  }

用法：python _memindex.py            # 全量建（约 1-3 分钟）
      python _memindex.py --verify   # 自检：必须命中 0xA8DEB0 的已知访问
"""
import os
import pickle
import sys
import time

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

import capstone

import findref as fr

DLL = fr.DEFAULT_DLL
IB = 0x180000000
HERE = os.path.dirname(os.path.abspath(__file__))
CACHE = os.path.join(HERE, "_cache_memindex.pkl")

# 关注的结构体位移（消息对象 + 常见容器头部）
WATCH = {0x0C, 0x18, 0x20, 0x28, 0x30, 0x38, 0x48, 0x50, 0x58, 0x68, 0x70,
         0x148, 0x164, 0x174, 0x180, 0x190, 0x198, 0x1C0, 0x1D0, 0x1D8}
STACK = {capstone.x86.X86_REG_RBP, capstone.x86.X86_REG_RSP}
X86 = capstone.x86


def build():
    secs = fr.parse_sections(DLL)
    sec = fr.code_section(secs)
    begins, ends = fr.load_funcs(DLL)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    t0 = time.time()
    watch = {d: [] for d in WATCH}
    func_disp = {}
    nfunc = 0
    ninsn = 0
    with open(DLL, "rb") as f:
        raw_all = f.read()
    for idx in range(len(begins)):
        b = begins[idx]
        e = ends[idx]
        if e <= b or e - b > 0x20000:
            continue
        off = b - 0xC00            # .text rva->file offset
        code = raw_all[off:off + (e - b)]
        if not code:
            continue
        nfunc += 1
        disp_set = set()
        for ins in md.disasm(code, IB + b):
            ninsn += 1
            for op in ins.operands:
                if op.type != X86.X86_OP_MEM:
                    continue
                if op.mem.base in STACK:
                    continue
                d = op.mem.disp
                if d in WATCH:
                    disp_set.add(d)
                    watch[d].append((b, ins.address - IB))
        if disp_set:
            func_disp[b] = disp_set
    print("函数 %d 个，指令 %d 条，耗时 %.1fs" % (nfunc, ninsn, time.time() - t0))
    return {"watch": watch, "func_disp": func_disp, "funcs": (list(begins), list(ends))}


def verify(data):
    got = {}
    for d, hits in data["watch"].items():
        for f, insn in hits:
            if 0xA8DEB0 <= insn < 0xA8DF9E:
                got.setdefault(d, []).append(insn)
    print("0xA8DEB0 内命中的关注位移：")
    for d in sorted(got):
        print("  +0x%03X  %s" % (d, [hex(x - IB) for x in got[d]]))
    need = {0x0C, 0x18, 0x28, 0x30}
    miss = need - set(got)
    print("自检: %s" % ("通过 ✅" if not miss else "缺 %s ❌" % [hex(x) for x in sorted(miss)]))
    return not miss


def main():
    if "--verify" in sys.argv and os.path.exists(CACHE):
        with open(CACHE, "rb") as f:
            data = pickle.load(f)
        return 0 if verify(data) else 1
    data = build()
    with open(CACHE, "wb") as f:
        pickle.dump(data, f, protocol=4)
    print("已写入 %s（%.1f MB）" % (CACHE, os.path.getsize(CACHE) / 1048576))
    verify(data)
    return 0


if __name__ == "__main__":
    sys.exit(main())
