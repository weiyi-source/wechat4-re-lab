# -*- coding: utf-8 -*-
"""rtti_vtable_scan.py —— 用 MSVC x64 的 RTTI（COL）精确识别 vtable 起点与类信息

背景（4.2.0.53 实测）：
  * vtable 的 **前 8 字节**（vtable-8）存的是 **指向 COL 的绝对 VA**（ImageBase+rva）；
  * COL 结构 = {signature=1, offset, cdOffset, pTypeDescriptor, pClassHierarchy, pSelf}，
    后三个都是 **32 位 RVA**；`pSelf` 必须等于 COL 自身的 RVA —— 这是识别 vtable 的硬判据；
  * 微信自家类的 TypeDescriptor（TD+16 起的修饰名）是**加密字节**，只有第三方库
    （Skia/ICU/std 等）才有明文 `.?AV...` 名字。所以本工具拿到的类名多为 None，
    但「vtable 起点 / 槽位 / 基类链」是可靠的。

用法：
  python rtti_vtable_scan.py <Weixin.dll> func 0x23D3150 0x23D3390 ...   # 这些函数落在哪些 vtable
  python rtti_vtable_scan.py <Weixin.dll> all                          # 全量统计 vtable 数量
  python rtti_vtable_scan.py <Weixin.dll> vtable 0x93AFC08             # 解一个 vtable
"""
import struct
import sys

import numpy as np
import pefile

CACHE = {}


def load(path):
    if path in CACHE:
        return CACHE[path]
    p = pefile.PE(path, fast_load=True)
    data = open(path, "rb").read()
    base = p.OPTIONAL_HEADER.ImageBase
    secs = []
    for s in p.sections:
        secs.append({
            "name": s.Name.rstrip(b"\x00").decode("latin1"),
            "va": s.VirtualAddress,
            "vsize": s.Misc_VirtualSize,
            "raw": s.PointerToRawData,
            "rsize": s.SizeOfRawData,
        })
    CACHE[path] = (p, data, base, secs)
    return CACHE[path]


def r2o(secs, rva):
    for s in secs:
        if s["va"] <= rva < s["va"] + max(s["vsize"], s["rsize"]):
            d = rva - s["va"]
            if d < s["rsize"]:
                return s["raw"] + d
    return None


def u64(data, secs, rva):
    o = r2o(secs, rva)
    if o is None or o + 8 > len(data):
        return None
    return struct.unpack_from("<Q", data, o)[0]


def u32(data, secs, rva):
    o = r2o(secs, rva)
    if o is None or o + 4 > len(data):
        return None
    return struct.unpack_from("<I", data, o)[0]


def col_at(data, secs, col_rva):
    """校验并解析 COL；返回 dict 或 None（校验 pSelf==col_rva 是关键）"""
    f = [u32(data, secs, col_rva + 4 * i) for i in range(6)]
    if any(x is None for x in f):
        return None
    sig, off, cdoff, td, chd, self_ = f
    if sig != 1 or self_ != col_rva:
        return None
    return {"col": col_rva, "td": td, "chd": chd}


def td_name(data, secs, td_rva):
    td = td_rva
    # TypeDescriptor: vfptr(8) spare(8) name[]
    if td is None:
        return None
    raw = data[r2o(secs, td + 16): r2o(secs, td + 16) + 96]
    if not raw or len(raw) < 16:
        return None
    nm = raw.split(b"\x00")[0]
    if len(nm) >= 3 and all(32 <= c < 127 for c in nm):
        return nm.decode("latin1")
    return "<encrypted:" + raw[:8].hex() + ">"


def vtable_start_of_slot(data, secs, base, slot_rva, max_slots=96):
    """从槽位 RVA 往前找 vtable 起点：start-8 必须是合法 COL 指针（VA）"""
    for k in range(max_slots):
        start = slot_rva - 8 * k
        if start <= 0:
            break
        prev = u64(data, secs, start - 8)
        if prev is None:
            break
        if not (base < prev < base + 0x20000000):
            continue
        col = col_at(data, secs, prev - base)
        if col:
            return start, col
    return None, None


def dump_vtable(data, secs, base, start, col, max_slots=32):
    print("vtable RVA 0x%08X  COL 0x%08X  TD 0x%08X  CHD 0x%08X"
          % (start, col["col"], col["td"], col["chd"]))
    print("  class name: %r" % (td_name(data, secs, col["td"]),))
    chd = col["chd"]
    if chd:
        sig = u32(data, secs, chd)
        num = u32(data, secs, chd + 8)
        arr = u32(data, secs, chd + 12)
        print("  CHD: sig=%s numBaseClasses=%s pBaseClassArray=0x%X" % (sig, num, arr or 0))
        if num and arr:
            for i in range(min(num, 12)):
                bcol = u32(data, secs, arr + 4 * i)
                if bcol:
                    c2 = col_at(data, secs, bcol)
                    print("    base[%d] COL=0x%08X name=%r"
                          % (i, bcol, td_name(data, secs, c2["td"]) if c2 else None))
    print("  slots:")
    for i in range(max_slots):
        q = u64(data, secs, start + 8 * i)
        if q is None:
            break
        rva = (q - base) if q >= base else q
        if rva <= 0x1000 or rva >= 0xC32A000:
            print("    [%2d] 0x%016X  <结束/非代码>" % (i, q))
            if i >= 6:
                break
            continue
        print("    [%2d] 0x%08X" % (i, rva))


def main():
    path = sys.argv[1]
    cmd = sys.argv[2] if len(sys.argv) > 2 else "all"
    p, data, base, secs = load(path)

    if cmd == "vtable":
        start = int(sys.argv[3], 0)
        prev = u64(data, secs, start - 8)
        col = col_at(data, secs, prev - base) if prev and prev > base else None
        if not col:
            print("0x%X 不是 vtable 起点（-8 不是合法 COL）" % start)
            return 1
        dump_vtable(data, secs, base, start, col)
        return 0

    if cmd == "func":
        for arg in sys.argv[3:]:
            frva = int(arg, 0)
            want = base + frva
            arr = np.frombuffer(data[:len(data) // 8 * 8], dtype=np.uint64)
            idx = np.nonzero(arr == want)[0]
            print("\n=== 函数 0x%08X：文件里 %d 处指针 ===" % (frva, len(idx)))
            for i in idx:
                hit_rva = None
                off = int(i) * 8
                for s in secs:
                    if s["raw"] <= off < s["raw"] + s["rsize"]:
                        hit_rva = s["va"] + off - s["raw"]
                        break
                if hit_rva is None:
                    print("  file 0x%X (非节内)" % off)
                    continue
                start, col = vtable_start_of_slot(data, secs, base, hit_rva)
                if start is None:
                    print("  slot rva 0x%08X  <找不到合法 vtable 起点>" % hit_rva)
                    continue
                slot = (hit_rva - start) // 8
                print("  slot rva 0x%08X -> vtable 0x%08X slot[%d] class=%r"
                      % (hit_rva, start, slot, td_name(data, secs, col["td"])))
        return 0

    if cmd == "all":
        n = len(data) // 8
        arr = np.frombuffer(data[:n * 8], dtype=np.uint64)
        cand = (arr >= base + 0x1000) & (arr < base + 0xC32A000)
        idx = np.nonzero(cand)[0]
        vt = []
        for i in idx[:400000]:
            off = int(i) * 8
            hit_rva = None
            for s in secs:
                if s["raw"] <= off < s["raw"] + s["rsize"]:
                    hit_rva = s["va"] + off - s["raw"]
                    break
            if hit_rva is None or hit_rva % 8:
                continue
            col = col_at(data, secs, int(arr[i]) - base)
            if col:
                vt.append((hit_rva + 8, col))
        print("全文件合法 vtable（vtable-8 指向自洽 COL）数量: %d" % len(vt))
        named = [(s, c) for s, c in vt if not str(td_name(data, secs, c["td"])).startswith("<encrypted")]
        print("其中类名明文可读（第三方库）: %d" % len(named))
        for s, c in vt[:10]:
            print("  vtable 0x%08X  class=%r" % (s, td_name(data, secs, c["td"])))
        return 0

    print("未知子命令")
    return 2


if __name__ == "__main__":
    sys.exit(main())
