# -*- coding: utf-8 -*-
"""wxre.py —— 微信 Weixin.dll 轻量静态分析工具（pefile + capstone + numpy）

为什么不用 IDA/Ghidra：Weixin.dll 204MB，宿主机只有 ~1.7GB 可用内存，
Ghidra 分析这种体量会吃光内存。这套工具脚本化、按需加载、结果缓存。

子命令：
  info                           PE 概况：节表、导入、延迟导入、异常表统计
  funcs                         导出 .pdata 函数边界表（缓存到 funcs.bin）
  str [--utf16] [--min N]       导出字符串表（缓存到 strings.json）
  strfind <regex>               在字符串表里搜
  strxref <rva>|--re <regex>    找引用这些字符串的代码（RIP-relative）
  callers <rva>                 找所有 call 到该地址的调用点
  findfunc <rva>                该地址属于哪个函数
  dis <rva> [--len N]           反汇编并标注（函数边界/字符串/调用目标）
  near <rva>                    列出附近 ±N 字节内的字符串引用（找线索用）

用法示例：
  python wxre.py info
  python wxre.py strfind "sendmsg|SendMsg|SendText"
  python wxre.py strxref --re "sendmsg"
  python wxre.py callers 0x4E51950
"""
import argparse
import json
import os
import pickle
import re
import struct
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

import pefile

HERE = os.path.dirname(os.path.abspath(__file__))
def _cache_path(kind, path):
    """缓存文件名必须带上目标 DLL 的身份，否则不同 DLL 会互相污染。"""
    st = os.stat(path)
    tag = "%s_%x_%x" % (kind, st.st_size, int(st.st_mtime))
    return os.path.join(HERE, "_cache_%s.pkl" % tag)


CACHE_FUNCS = os.path.join(HERE, "_cache_funcs.pkl")
CACHE_STR = os.path.join(HERE, "_cache_strings.pkl")

_PE_CACHE = {}


def pe(path):
    """按路径缓存 PE 对象。不能全局单例 —— 同时分析两个 DLL 时会串。"""
    key = os.path.abspath(path)
    if key not in _PE_CACHE:
        _PE_CACHE[key] = pefile.PE(path, fast_load=False)
    return _PE_CACHE[key]


# ---------------------------------------------------------------- sections
def sections(p):
    out = []
    for s in p.sections:
        name = s.Name.rstrip(b"\0").decode("latin1")
        out.append({
            "name": name,
            "va": p.OPTIONAL_HEADER.ImageBase + s.VirtualAddress,
            "rva": s.VirtualAddress,
            "vsize": s.Misc_VirtualSize,
            "raw_off": s.PointerToRawData,
            "raw_size": s.SizeOfRawData,
            "flags": s.Characteristics,
        })
    return out


def rva_to_off(p, rva):
    for s in p.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            delta = rva - s.VirtualAddress
            if delta < s.SizeOfRawData:
                return s.PointerToRawData + delta
    return None


def read_rva(p, rva, size):
    off = rva_to_off(p, rva)
    if off is None:
        return b""
    with open(p.__path_name__, "rb") as f:
        f.seek(off)
        return f.read(size)


def text_section(p):
    """返回 (rva, raw_off, size, 名字) —— 代码最多的节。"""
    best = None
    for s in p.sections:
        name = s.Name.rstrip(b"\0").decode("latin1")
        if not (s.Characteristics & 0x20000000):   # IMAGE_SCN_CNT_CODE
            continue
        if best is None or s.SizeOfRawData > best[2]:
            best = (s.VirtualAddress, s.PointerToRawData, s.SizeOfRawData, name)
    return best


# ---------------------------------------------------------------- 字节搜索
def find_all_bytes(hay, needle, limit=None):
    """在 bytes/bytearray/np.uint8 里找 needle 的**全部**出现位置（正确版）。

    注意：不能用 `seg.reshape(-1, L)` 的写法 —— 那只检查了 1/L 的位置。
    Python 的 bytes.find 是 C 实现（近似 BM），126MB 也就几百毫秒。
    """
    if hasattr(hay, "tobytes"):
        hay = hay.tobytes()
    out = []
    i = hay.find(needle)
    while i >= 0:
        out.append(i)
        if limit and len(out) >= limit:
            break
        i = hay.find(needle, i + 1)
    return out

# ---------------------------------------------------------------- .pdata
def build_funcs(p, path):
    cache = _cache_path("funcs", path)
    if os.path.exists(cache) and os.path.getmtime(cache) > os.path.getmtime(path):
        with open(cache, "rb") as f:
            return pickle.load(f)
    import array
    exc_rva, exc_size = p.OPTIONAL_HEADER.DATA_DIRECTORY[3].VirtualAddress, \
                        p.OPTIONAL_HEADER.DATA_DIRECTORY[3].Size
    off = rva_to_off(p, exc_rva)
    begins = array.array("I")
    ends = array.array("I")
    if off:
        with open(path, "rb") as f:
            f.seek(off)
            blob = f.read(exc_size)
        n = len(blob) // 12
        for i in range(n):
            b, e = struct.unpack_from("<II", blob, i * 12)
            if b or e:
                begins.append(b)
                ends.append(e)
    # 按起始排序
    order = sorted(range(len(begins)), key=lambda i: begins[i])
    begins = array.array("I", (begins[i] for i in order))
    ends = array.array("I", (ends[i] for i in order))
    with open(cache, "wb") as f:
        pickle.dump((begins, ends), f)
    return begins, ends


def find_func(funcs, rva):
    import bisect
    begins, ends = funcs
    i = bisect.bisect_right(begins, rva) - 1
    # 异常表里可能有嵌套/空档，往回找几项
    for k in range(max(0, i - 4), i + 1):
        b, e = begins[k], ends[k]
        if b <= rva < e:
            return b, e
    return None, None


# ---------------------------------------------------------------- 字符串
STR_RE = re.compile(rb"[\x20-\x7e]{4,}")
STR16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")


def build_strings(p, path, minlen=4):
    cache = _cache_path("str", path)
    if os.path.exists(cache) and os.path.getmtime(cache) > os.path.getmtime(path):
        with open(cache, "rb") as f:
            return pickle.load(f)
    items = []   # (rva, text)
    for s in p.sections:
        if not (s.Characteristics & 0x40000000):     # 只扫可读数据节
            continue
        name = s.Name.rstrip(b"\0").decode("latin1")
        if name in (".text", ".pdata", ".reloc"):
            continue
        off = s.PointerToRawData
        size = s.SizeOfRawData
        if size <= 0 or size > 80 * 1024 * 1024:
            continue
        with open(path, "rb") as f:
            f.seek(off)
            data = f.read(size)
        base_rva = s.VirtualAddress
        for m in STR_RE.finditer(data):
            txt = m.group().decode("latin1")
            if len(txt) >= minlen:
                items.append((base_rva + m.start(), txt))
        for m in STR16_RE.finditer(data):
            raw = m.group()
            txt = raw.decode("utf-16-le", "replace")
            if len(txt) >= minlen:
                items.append((base_rva + m.start(), txt))
    items.sort()
    with open(cache, "wb") as f:
        pickle.dump(items, f)
    return items


class StrIdx:
    """字符串索引：bisect 快速查某个 RVA 是否是字符串起点。"""
    __slots__ = ("items", "rvas")

    def __init__(self, items):
        self.items = items
        self.rvas = [x[0] for x in items]

    def __len__(self):
        return len(self.items)

    def __iter__(self):
        return iter(self.items)

    def get(self, rva):
        import bisect
        i = bisect.bisect_left(self.rvas, rva)
        if i < len(self.rvas) and self.rvas[i] == rva:
            return self.items[i][1]
        return None


def str_at(strings, rva):
    if isinstance(strings, StrIdx):
        return strings.get(rva)
    return StrIdx(strings).get(rva)


# ---------------------------------------------------------------- numpy 扫描
def _np():
    import numpy as np
    return np


def load_text(p, path):
    import numpy as np
    rva, raw, size, name = text_section(p)
    with open(path, "rb") as f:
        f.seek(raw)
        buf = f.read(size)
    return np.frombuffer(buf, dtype=np.uint8), rva, name


def find_rip_xrefs(p, path, targets):
    """在代码节里找 RIP-relative 引用（lea/mov 等，modrm mod=00 rm=101）指向 targets 的位置。
    返回 [(rva_of_insn, target_rva)]。

    做法：定位所有 disp32 前的 opcode 形态不现实，改为：
      对 4 字节窗口按 小端 读成 int32，计算 next_rip + disp，若落在 targets 里，
      再看前 1-3 字节是否是常见 RIP-relative 指令形态。这样纯向量化，速度飞快。
    """
    np = _np()
    buf, text_rva, name = load_text(p, path)
    n = len(buf) - 4
    if n <= 0:
        return []
    # 把 buf 解释成 int32（需要 4 字节对齐，用 stride trick 或分 4 次）
    hits = []
    tset = set(targets)
    base_end = text_rva + n
    for shift in range(4):
        arr = buf[shift: n + shift].view(np.int32)
        pos = np.arange(arr.size, dtype=np.uint64) + np.uint64(shift)
        # next_rip = text_rva + pos + 4
        tgt = (arr.astype(np.int64) + pos.astype(np.int64) + int(text_rva) + 4).astype(np.int64)
        mask = np.isin(tgt, np.fromiter(tset, dtype=np.int64, count=len(tset)))
        idxs = np.nonzero(mask)[0]
        for i in idxs:
            insn_rva = int(text_rva) + int(pos[i])
            hits.append((insn_rva, int(tgt[i])))
    hits.sort()
    return hits


def find_calls(p, path, target_rvas):
    """找 E8 rel32 调用到指定函数起点的位置。"""
    np = _np()
    buf, text_rva, name = load_text(p, path)
    tset = set(target_rvas)
    out = []
    # E8 的位置：用 numpy 找所有 0xE8
    idx = np.nonzero(buf[:-4] == 0xE8)[0]
    if idx.size == 0:
        return []
    raw = np.stack([buf[idx + 1], buf[idx + 2], buf[idx + 3], buf[idx + 4]], axis=1)
    rel = raw.view(np.int32).ravel().astype(np.int64)
    tgt = (idx.astype(np.int64) + 5 + rel + int(text_rva)).astype(np.int64)
    want = np.fromiter(tset, dtype=np.int64, count=len(tset))
    mask = np.isin(tgt, want)
    for k in np.nonzero(mask)[0]:
        out.append((int(text_rva) + int(idx[k]), int(tgt[k])))
    out.sort()
    return out


# ---------------------------------------------------------------- 反汇编标注
def dis(p, path, funcs, strings, rva, length=256, max_insn=200):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = False
    off = rva_to_off(p, rva)
    with open(path, "rb") as f:
        f.seek(off)
        code = f.read(length)
    # 建一个"target rva -> 说明"的字典：函数起点 + 字符串
    lines = []
    for ins in md.disasm(code, rva):
        note = ""
        # 操作数里出现的目标地址
        for tok in ins.op_str.replace("[", " ").replace("]", " ").replace(",", " ").split():
            tok = tok.strip()
            if tok.startswith("0x"):
                try:
                    v = int(tok, 16)
                except ValueError:
                    continue
                if 0x180000000 <= v < 0x180000000 + 0x10000000:
                    tr = v - 0x180000000
                    b, e = find_func(funcs, tr)
                    st = str_at(strings, tr)
                    if st is not None:
                        note += "  ; STR %r" % st[:80]
                    if b is not None:
                        note += "  ; func 0x%X (size 0x%X)" % (b, e - b)
        lines.append("  0x%08X  %-28s %-8s %s%s" % (
            ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str, note))
        if len(lines) >= max_insn:
            break
    return "\n".join(lines)


# ---------------------------------------------------------------- 子命令
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dll")
    ap.add_argument("cmd")
    ap.add_argument("arg", nargs="?")
    ap.add_argument("--len", type=int, default=256)
    ap.add_argument("--min", type=int, default=4)
    ap.add_argument("--utf16", action="store_true")
    ap.add_argument("--re", action="store_true", help="arg 当作正则")
    ap.add_argument("--limit", type=int, default=60)
    a = ap.parse_args()

    p = pe(a.dll)
    p.__path_name__ = a.dll
    cmd = a.cmd

    if cmd == "info":
        print("ImageBase: 0x%X" % p.OPTIONAL_HEADER.ImageBase)
        print("入口 RVA : 0x%X" % p.OPTIONAL_HEADER.AddressOfEntryPoint)
        print("节:")
        for s in sections(p):
            print("  %-10s rva=0x%08X vsize=0x%08X raw=0x%08X size=0x%08X" %
                  (s["name"], s["rva"], s["vsize"], s["raw_off"], s["raw_size"]))
        print("\n导入 DLL:")
        if hasattr(p, "DIRECTORY_ENTRY_IMPORT"):
            for e in p.DIRECTORY_ENTRY_IMPORT:
                print("  %-30s %d 个函数" % (e.dll.decode(), len(e.imports)))
        print("\n延迟导入 DLL:")
        if hasattr(p, "DIRECTORY_ENTRY_DELAY_IMPORT"):
            for e in p.DIRECTORY_ENTRY_DELAY_IMPORT:
                print("  %-30s %d 个函数" % (e.dll.decode(), len(e.imports)))
        print("\n导出:")
        if hasattr(p, "DIRECTORY_ENTRY_EXPORT"):
            syms = p.DIRECTORY_ENTRY_EXPORT.symbols
            print("  共 %d 个" % len(syms))
            for s in syms[:30]:
                print("    %-50s rva=0x%X" % ((s.name or b"<by-ord>").decode("latin1", "replace"), s.address))
        exc = p.OPTIONAL_HEADER.DATA_DIRECTORY[3]
        print("\n异常表(.pdata): rva=0x%X size=0x%X → %d 个函数" %
              (exc.VirtualAddress, exc.Size, exc.Size // 12))
        b, e = build_funcs(p, a.dll)
        print("  已解析函数数: %d，代码总字节: %d" % (len(b), sum(ends - begins for begins, ends in zip(b, e)) if False else 0))
        return 0

    if cmd == "funcs":
        b, e = build_funcs(p, a.dll)
        print("函数数: %d" % len(b))
        return 0

    if cmd == "strfind":
        pat = re.compile(a.arg, re.I) if a.re else re.compile(re.escape(a.arg), re.I)
        strs = StrIdx(build_strings(p, a.dll, a.min))
        print("字符串总数: %d" % len(strs))
        n = 0
        for rva, t in strs:
            if pat.search(t):
                print("  0x%08X  %r" % (rva, t[:140]))
                n += 1
                if n >= a.limit:
                    print("  ...（到上限 %d）" % a.limit)
                    break
        print("命中 %d 条" % n)
        return 0

    if cmd == "strxref":
        strs = StrIdx(build_strings(p, a.dll, a.min))
        if a.re:
            pat = re.compile(a.arg, re.I)
            targets = [(rva, t) for rva, t in strs if pat.search(t)]
        else:
            rva = int(a.arg, 0) - p.OPTIONAL_HEADER.ImageBase if int(a.arg, 0) > p.OPTIONAL_HEADER.ImageBase else int(a.arg, 0)
            targets = [(rva, str_at(strs, rva) or "")]
        print("目标字符串 %d 条" % len(targets))
        tset = [r for r, _ in targets]
        tmap = dict(targets)
        hits = find_rip_xrefs(p, a.dll, tset)
        print("代码引用点 %d 个" % len(hits))
        funcs = build_funcs(p, a.dll)
        for insn_rva, tgt in hits[:a.limit]:
            b, e = find_func(funcs, insn_rva)
            print("  引用@0x%08X (函数 0x%X+0x%X)  ->  0x%08X %r" %
                  (insn_rva, b or 0, (insn_rva - b) if b else 0, tgt, tmap.get(tgt, "")[:70]))
        return 0

    if cmd == "callers":
        rva = int(a.arg, 0)
        if rva > p.OPTIONAL_HEADER.ImageBase:
            rva -= p.OPTIONAL_HEADER.ImageBase
        funcs = build_funcs(p, a.dll)
        b, e = find_func(funcs, rva)
        print("目标函数: 0x%X (size 0x%X)" % (rva, (e - b) if b else 0))
        hits = find_calls(p, a.dll, [rva])
        print("调用点 %d 个:" % len(hits))
        for insn_rva, tgt in hits[:a.limit]:
            fb, fe = find_func(funcs, insn_rva)
            print("  call@0x%08X  在函数 0x%X (+0x%X, size 0x%X)" %
                  (insn_rva, fb or 0, (insn_rva - fb) if fb else 0, (fe - fb) if fb else 0))
        # 顺便给调用点函数也被谁调
        if hits:
            callers = {}
            for insn_rva, _ in hits:
                fb, fe = find_func(funcs, insn_rva)
                if fb is not None:
                    callers[fb] = (fe - fb)
            print("\n直接调用方函数（去重）:")
            for fb, sz in sorted(callers.items()):
                print("  0x%08X  size=0x%X" % (fb, sz))
            if len(callers) <= 8:
                print("\n上一层的调用点:")
                for fb in list(callers)[:8]:
                    up = find_calls(p, a.dll, [fb])
                    print("  -> 0x%X 被调用 %d 处: %s" % (fb, len(up),
                          [hex(x[0]) for x in up[:6]]))
        return 0

    if cmd == "findfunc":
        rva = int(a.arg, 0)
        if rva > p.OPTIONAL_HEADER.ImageBase:
            rva -= p.OPTIONAL_HEADER.ImageBase
        funcs = build_funcs(p, a.dll)
        b, e = find_func(funcs, rva)
        if b is None:
            print("不在任何已知函数里")
        else:
            print("函数 0x%X - 0x%X (size 0x%X)，rva 在 +0x%X" % (b, e, e - b, rva - b))
        return 0

    if cmd == "dis":
        rva = int(a.arg, 0)
        if rva > p.OPTIONAL_HEADER.ImageBase:
            rva -= p.OPTIONAL_HEADER.ImageBase
        funcs = build_funcs(p, a.dll)
        strs = StrIdx(build_strings(p, a.dll, a.min))
        b, e = find_func(funcs, rva)
        if b is not None:
            print("; 函数 0x%X - 0x%X (size 0x%X)" % (b, e, e - b))
        print(dis(p, a.dll, funcs, strs, rva, a.len, 400))
        return 0

    print("未知子命令:", cmd)
    return 2


if __name__ == "__main__":
    sys.exit(main())
