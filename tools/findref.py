# -*- coding: utf-8 -*-
"""_findref.py —— 低内存「引用点 / 调用点」扫描器（替代 wxre.find_rip_xrefs 的重活路径）

为什么要重写
------------
`wxre.find_rip_xrefs` 会把 126MB 的 .text 一次性读进内存，再把整段 view 成 int32
后 `.astype(np.int64)`，并同时建 pos(int64) 和 tgt(int64) 三个数组 —— 峰值 >2GB。
宿主可用内存只有 ~1GB 时这会触发疯狂换页，把 VirtualBox 的 vCPU 线程饿死，
客机出现 `TM: Giving up catch-up attempt` 乃至彻底失联（2026-12-01 00:24 实锤）。

本脚本改用：mmap + 8MB 分块 + **int32 取模算术**（目标 RVA 都在 int32 范围内，
disp32 加法天然模 2^32，无需 int64），峰值 <100MB，速度反而更快。

用法
----
  python _findref.py refs 0x9071398                # RIP-relative disp32 指向该 RVA
  python _findref.py refs 0x9071398 0x90713C0      # 多目标
  python _findref.py calls 0xA8DEB0                # E8 rel32 调用该 RVA
  python _findref.py refs 0x9071398 --hex          # 命中点前后原始字节
  python _findref.py refs 0x9071398 --limit 200    # 最多打印多少条（默认 80）

输出：每条命中给出 「指令 RVA / 所在函数 / 函数内偏移 / 前后各 3 字节」
"""
import argparse
import bisect
import mmap
import os
import struct
import sys

import numpy as np

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DLL = os.environ.get("WX_DLL") or os.path.join(HERE, "Weixin_4.2.0.53.dll")
IMGBASE = 0x180000000


# ------------------------------------------------------------------ PE 节表
def parse_sections(path):
    """极简 PE 节表解析（不依赖 pefile，省内存）。"""
    with open(path, "rb") as f:
        head = f.read(0x1000)
    e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
    coff = e_lfanew + 4
    nsec = struct.unpack_from("<H", head, coff + 2)[0]
    opt_size = struct.unpack_from("<H", head, coff + 16)[0]
    opt = coff + 20
    secoff = opt + opt_size
    out = []
    for i in range(nsec):
        o = secoff + i * 40
        name = head[o:o + 8].rstrip(b"\0").decode("latin1")
        vsize, vaddr, rsize, roff = struct.unpack_from("<IIII", head, o + 8)
        chars = struct.unpack_from("<I", head, o + 36)[0]
        out.append(dict(name=name, rva=vaddr, vsize=vsize, raw=roff, rsize=rsize, chars=chars))
    return out


def code_section(secs):
    best = None
    for s in secs:
        if not (s["chars"] & 0x20000000):
            continue
        if best is None or s["rsize"] > best["rsize"]:
            best = s
    return best


# ------------------------------------------------------------------ 函数表缓存
def load_funcs(path):
    """复用 wxre.py 的 .pdata 缓存（按 大小_mtime 命名）。"""
    st = os.stat(path)
    cache = os.path.join(HERE, "_cache_funcs_%x_%x.pkl" % (st.st_size, int(st.st_mtime)))
    if os.path.exists(cache):
        import pickle
        with open(cache, "rb") as f:
            begins, ends = pickle.load(f)
        return begins, ends
    # 没缓存就自己解析 .pdata（只有几 MB，很便宜）
    secs = parse_sections(path)
    with open(path, "rb") as f:
        head = f.read(0x1000)
        e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
        opt = e_lfanew + 24
        magic = struct.unpack_from("<H", head, opt)[0]
        dd = opt + (112 if magic == 0x20B else 96)
        exc_rva, exc_size = struct.unpack_from("<II", head, dd + 3 * 8)
    off = rva_to_raw(secs, exc_rva)
    begins, ends = [], []
    if off is not None:
        with open(path, "rb") as f:
            f.seek(off)
            blob = f.read(exc_size)
        for i in range(len(blob) // 12):
            b, e = struct.unpack_from("<II", blob, i * 12)
            if b or e:
                begins.append(b)
                ends.append(e)
    order = sorted(range(len(begins)), key=lambda i: begins[i])
    import array
    begins = array.array("I", (begins[i] for i in order))
    ends = array.array("I", (ends[i] for i in order))
    return begins, ends


def rva_to_raw(secs, rva):
    for s in secs:
        if s["rva"] <= rva < s["rva"] + max(s["vsize"], s["rsize"]):
            d = rva - s["rva"]
            if d < s["rsize"]:
                return s["raw"] + d
    return None


class FuncIndex:
    def __init__(self, begins, ends):
        self.b = begins
        self.e = ends

    def get(self, rva):
        i = bisect.bisect_right(self.b, rva) - 1
        for k in range(max(0, i - 4), i + 1):
            if self.b[k] <= rva < self.e[k]:
                return self.b[k], self.e[k]
        return None, None


# ------------------------------------------------------------------ 扫描核心
def scan_refs(mm, sec, targets, chunk_mb, hexout):
    """在代码节里找 RIP-relative disp32（modrm mod=00 rm=101 后面的 4 字节）。"""
    tset = {int(t) & 0xFFFFFFFF for t in targets}
    text_rva = sec["rva"]
    size = sec["rsize"]
    chunk = chunk_mb * 1024 * 1024
    hits = []
    for base in range(0, size, chunk):
        n = min(chunk, size - base)
        if n < 8:
            break
        raw = mm[sec["raw"] + base: sec["raw"] + base + n]
        if n < 8:
            continue
        # 按字节对齐 a（0..3）把 buffer view 成 int32：第 i 个 disp32 起始字节 = a+4i
        for a in range(4):
            L = (n - a) // 4
            if L <= 0:
                continue
            arr = np.frombuffer(raw, dtype=np.int32, count=L, offset=a)
            pos = (np.arange(L, dtype=np.int32) << 2)
            k = np.int32((text_rva + base + a + 4) & 0xFFFFFFFF)
            tgt = (arr + pos) + k          # 模 2^32 加法，结果天然正确
            for t in tset:
                m = tgt == np.int32(t)
                if not m.any():
                    continue
                for i in np.nonzero(m)[0]:
                    disp_pos = base + a + 4 * int(i)        # disp32 在节内偏移
                    hits.append((disp_pos, t, 0))
    # 命中很少，用 capstone 回验「确实是一条 RIP-relative 指令且目标一致」
    out = []
    for disp_pos, t, _ in hits:
        insn_rva = verify_rip_ref(mm, sec, disp_pos, t)
        if insn_rva is not None:
            out.append((insn_rva, t, disp_pos))
    out.sort()
    return out


def verify_rip_ref(mm, sec, disp_pos, target):
    """从 disp_pos 前 7 字节起逐字节尝试反汇编，找一条指令：RIP 相对、目标==target、
    disp32 恰好落在 disp_pos。返回指令 RVA；不像真引用则返回 None。"""
    import capstone
    lo = max(0, disp_pos - 7)
    code = mm[sec["raw"] + lo: sec["raw"] + disp_pos + 4]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    base_rva = sec["rva"] + lo
    for start in range(0, disp_pos - lo):
        for ins in md.disasm(code[start:], base_rva + start):
            # 注意：这里 disasm 的 base 传的是 **RVA**（不是 VA），所以
            # ins.address / 计算出的目标都是 RVA。早期版本误按 VA 减 IMGBASE，
            # 导致 end_off 永远对不上、refs 恒为 0 命中（2026-12-01 修复）。
            end_off = (ins.address - sec["rva"]) + ins.size - 1
            # disp32 占 4 字节 [disp_pos, disp_pos+4)，所以指令最后一个字节 = disp_pos+3
            if end_off != disp_pos + 3:
                # 只有「指令最后一个字节 == disp32 末字节」才可能包含这个 disp32
                break
            for op in ins.operands:
                if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                    if (ins.address + ins.size + op.mem.disp) == target:
                        return ins.address - sec["rva"]
            break
    return None


def scan_calls(mm, sec, targets, chunk_mb):
    tset = {int(t) & 0xFFFFFFFF for t in targets}
    text_rva = sec["rva"]
    size = sec["rsize"]
    chunk = chunk_mb * 1024 * 1024
    hits = []
    for base in range(0, size, chunk):
        n = min(chunk, size - base)
        if n < 8:
            break
        raw = mm[sec["raw"] + base: sec["raw"] + base + n]
        buf = np.frombuffer(raw, dtype=np.uint8)
        idx = np.nonzero(buf[:-4] == 0xE8)[0]
        if idx.size == 0:
            continue
        # rel32 在 E8 之后 4 字节。注意 Windows 上 numpy 的 Python int 是 32 位 C long，
        # 不能直接写 `rel - 2**32`，必须走 np.int64。
        b1 = buf[idx + 1].astype(np.int64)
        b2 = buf[idx + 2].astype(np.int64)
        b3 = buf[idx + 3].astype(np.int64)
        b4 = buf[idx + 4].astype(np.int64)
        rel = b1 | (b2 << 8) | (b3 << 16) | (b4 << 24)
        rel = np.where(rel >= 2 ** 31, rel - 2 ** 32, rel).astype(np.int32)
        pos32 = idx.astype(np.int32)
        base32 = np.int32((text_rva + base + 5) & 0xFFFFFFFF)
        tgt = (pos32 + rel) + base32      # int32 模 2^32 加法，结果位模式正确
        for t in tset:
            for i in np.nonzero(tgt == np.int32(t))[0]:
                hits.append((text_rva + base + int(idx[i]), t, base + int(idx[i])))
    hits.sort()
    return hits


def hex_around(mm, sec, sec_off, before=8, after=8):
    lo = max(0, sec_off - before)
    hi = min(sec["rsize"], sec_off + after)
    raw = mm[sec["raw"] + lo: sec["raw"] + hi]
    parts = []
    for i, b in enumerate(raw):
        mark = "*" if lo + i == sec_off else " "
        parts.append("%02X%s" % (b, mark))
    return " ".join(parts)


def scan_disps(mm, sec, disps, chunk_mb):
    """找「内存操作数位移 == disp」的指令：先在 .text 里搜 4 字节 LE == disp
    （4 字节特定模式出现次数很少），再用 capstone 从可能的指令起点回验。"""
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    text_rva = sec["rva"]
    size = sec["rsize"]
    chunk = chunk_mb * 1024 * 1024
    out = []
    pats = [(d, np.frombuffer(struct.pack("<I", d), dtype=np.uint8)) for d in set(disps)]
    for base in range(0, size, chunk):
        n = min(chunk, size - base)
        if n < 16:
            break
        raw = mm[sec["raw"] + base: sec["raw"] + base + n]
        buf = np.frombuffer(raw, dtype=np.uint8)
        for d, pat in pats:
            m = ((buf[:-3] == pat[0]) & (buf[1:-2] == pat[1]) &
                 (buf[2:-1] == pat[2]) & (buf[3:] == pat[3]))
            for q in np.nonzero(m)[0].tolist():     # q = disp32 在块内的起始偏移
                for back in range(1, 5):            # 指令起点最多在 disp 前 4 字节
                    start = q - back
                    if start < 0:
                        continue
                    code = raw[start:q + 4]
                    got = list(md.disasm(code, IMGBASE + text_rva + base + start, count=1))
                    if not got:
                        continue
                    ins = got[0]
                    # disp32 是内存操作数的最后 4 字节 ⇒ 指令末字节 == q+3
                    if start + ins.size - 1 != q + 3:
                        continue
                    if any(op.type == capstone.x86.X86_OP_MEM and op.mem.disp == d
                           for op in ins.operands):
                        out.append((ins.address - IMGBASE, d))
                        break
    return sorted(set(out))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["refs", "calls", "disp"])
    ap.add_argument("targets", nargs="+")
    ap.add_argument("--dll", default=DEFAULT_DLL)
    ap.add_argument("--chunk-mb", type=int, default=8)
    ap.add_argument("--limit", type=int, default=80)
    ap.add_argument("--hex", action="store_true")
    ap.add_argument("--funcs", action="store_true", help="附加所在函数信息（默认开）")
    a = ap.parse_args()

    targets = []
    for t in a.targets:
        v = int(t, 0)
        if v >= IMGBASE:
            v -= IMGBASE
        targets.append(v)

    secs = parse_sections(a.dll)
    sec = code_section(secs)
    fi = FuncIndex(*load_funcs(a.dll))
    with open(a.dll, "rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            print("代码节 %s rva=0x%X rsize=0x%X  目标 %s" %
                  (sec["name"], sec["rva"], sec["rsize"], [hex(t) for t in targets]))
            if a.mode == "refs":
                hits = scan_refs(mm, sec, targets, a.chunk_mb, a.hex)
            elif a.mode == "calls":
                hits = scan_calls(mm, sec, targets, a.chunk_mb)
            else:
                hits = [(r, d, 0) for r, d in scan_disps(mm, sec, targets, a.chunk_mb)]
            print("命中 %d 处" % len(hits))
            shown = 0
            for insn_rva, tgt, sec_off in hits:
                if shown >= a.limit:
                    print("  ...（到上限 %d，共 %d）" % (a.limit, len(hits)))
                    break
                fb, fe = fi.get(insn_rva)
                fs = ("函数 0x%X +0x%X (size 0x%X)" % (fb, insn_rva - fb, fe - fb)) if fb else "（不在 .pdata 内）"
                print("  0x%08X -> 0x%08X   %s" % (insn_rva, tgt, fs))
                if a.hex:
                    print("      %s" % hex_around(mm, sec, sec_off))
                shown += 1
            # 命中函数去重统计
            funcs = {}
            for insn_rva, _, _ in hits:
                fb, fe = fi.get(insn_rva)
                if fb:
                    funcs[fb] = fe - fb
            if funcs:
                print("\n涉及函数 %d 个：" % len(funcs))
                for fb, sz in sorted(funcs.items()):
                    cnt = sum(1 for r, _, _ in hits if fi.get(r)[0] == fb)
                    print("  0x%X size=0x%X  %d 处" % (fb, sz, cnt))
        finally:
            mm.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
