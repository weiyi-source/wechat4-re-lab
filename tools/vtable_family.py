# -*- coding: utf-8 -*-
"""vtable_family.py —— 按「共享基类槽位」把 vtable 聚成继承家族

原理（4.2.0.53 实测）：
  MSVC x64 的 vtable 起点 = 第一个虚函数地址，起点前 8 字节存 COL 的绝对 VA；
  COL = {sig=1, offset, cdOffset, pTypeDescriptor(RVA), pClassHierarchy(RVA), pSelf(RVA)}，
  其中 pSelf 必须等于 COL 自身 RVA —— 用它可以把全文件的 vtable 一个不漏地找出来。
  同一基类的派生类 vtable 会**共享基类那些槽位**（槽号不变），所以：
      给定种子 vtable 的若干槽位 → 找出所有共享这些槽位的 vtable = 同族类。

微信自家类的 TypeDescriptor 名字是加密的（读出 <encrypted:...>），
但槽位共享关系仍然可靠。

用法：
  python vtable_family.py <Weixin.dll> --seed 0x93AFC08 --slots 1,2,3
  python vtable_family.py <Weixin.dll> --stats                  # 全量 vtable 统计
  python vtable_family.py <Weixin.dll> --dump 0x93AFC08         # 解一个 vtable
"""
import argparse
import bisect
import struct
import sys

import numpy as np
import pefile

IMAGE_SIZE = {}


def load(path):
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
    IMAGE_SIZE[path] = p.OPTIONAL_HEADER.SizeOfImage
    return data, base, secs, p


def build_maps(secs):
    """返回 (rva->off 用的区间表, 排序后的 raw 起点)"""
    raws = sorted((s["raw"], s["raw"] + s["rsize"], s["va"]) for s in secs)
    return raws


def off2rva(raws, off):
    i = bisect.bisect_right(raws, (off, 1 << 62, 0)) - 1
    if i < 0:
        return None
    a, b, va = raws[i]
    if a <= off < b:
        return va + (off - a)
    return None


def rva2off(raws, rva):
    for a, b, va in raws:
        if va <= rva:
            d = rva - va
            if d < (b - a):
                return a + d
    return None


def find_cols(data, raws):
    """扫全文件找 COL：dword==1(signature) 且 +0x14 的 pSelf == 自身 RVA"""
    n4 = len(data) // 4
    u32 = np.frombuffer(data[:n4 * 4], dtype=np.uint32)
    ones = np.nonzero(u32 == 1)[0]
    cols = {}
    for i in ones:
        off = int(i) * 4
        if off + 24 > len(data):
            continue
        rva = off2rva(raws, off)
        if rva is None:
            continue
        if int(u32[(off + 20) // 4]) != rva:      # pSelf 必须等于自身 RVA
            continue
        cols[rva] = (int(u32[(off + 12) // 4]), int(u32[(off + 16) // 4]))
    return cols


def find_all_vtables(data, base, secs, raws, img_size):
    """全文件找 vtable：qword 值 == base+COL_rva"""
    cols = find_cols(data, raws)
    if not cols:
        return [], cols
    col_arr = np.asarray(sorted(cols), dtype=np.uint64)
    n = len(data) // 8
    q = np.frombuffer(data[:n * 8], dtype=np.uint64)
    cand_idx = np.nonzero((q > base) & (q < base + img_size))[0]
    vts = []
    if len(cand_idx):
        vals = q[cand_idx] - base
        pos = np.searchsorted(col_arr, vals)
        ok = pos < len(col_arr)
        ok[ok] &= (col_arr[pos[ok]] == vals[ok])
        for j in np.nonzero(ok)[0]:
            fo = int(cand_idx[j]) * 8
            start_rva = off2rva(raws, fo)
            if start_rva is None:
                continue
            vts.append((start_rva + 8, int(vals[j])))
    return vts, cols


def read_slots(data, raws, start, base, maxn=24):
    out = []
    off = rva2off(raws, start)
    for i in range(maxn):
        if off is None or off + 8 * (i + 1) > len(data):
            break
        v = struct.unpack_from("<Q", data, off + 8 * i)[0]
        if v > base and v < base + 0x20000000:
            out.append(v - base)
        else:
            break
    return out


def td_name(data, raws, td):
    off = rva2off(raws, td + 16)
    if off is None:
        return None
    raw = data[off:off + 96].split(b"\x00")[0]
    if len(raw) >= 3 and all(32 <= c < 127 for c in raw):
        return raw.decode("latin1")
    return "<encrypted:%s>" % data[off:off + 6].hex()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dll")
    ap.add_argument("--seed", type=lambda s: int(s, 0))
    ap.add_argument("--slots", default="1,2,3")
    ap.add_argument("--dump", type=lambda s: int(s, 0))
    ap.add_argument("--stats", action="store_true")
    ap.add_argument("--max", type=int, default=80)
    a = ap.parse_args()

    data, base, secs, p = load(a.dll)
    raws = build_maps(secs)
    img_size = p.OPTIONAL_HEADER.SizeOfImage
    print("building vtable index ...")
    vts, cols = find_all_vtables(data, base, secs, raws, img_size)
    print("合法 vtable 数: %d   COL 数: %d" % (len(vts), len(cols)))

    if a.stats:
        named = sum(1 for s, c in vts if not td_name(data, raws, cols[c][0]).startswith("<encrypted"))
        print("类名明文可读（第三方库）: %d ；加密（微信自家）: %d" % (named, len(vts) - named))
        return 0

    if a.dump is not None:
        start = a.dump
        prev_off = rva2off(raws, start - 8)
        col = struct.unpack_from("<Q", data, prev_off)[0] - base
        if col not in cols:
            print("0x%X 不是 vtable 起点" % start)
            return 1
        sl = read_slots(data, raws, start, base)
        print("vtable 0x%08X  COL 0x%08X  TD %s  slots=%d"
              % (start, col, td_name(data, raws, cols[col][0]), len(sl)))
        for i, s in enumerate(sl):
            print("  [%2d] 0x%08X" % (i, s))
        return 0

    if a.seed is None:
        print("需要 --seed 或 --dump/--stats")
        return 2

    seed_slots = [int(x, 0) for x in a.slots.split(",")]
    seed = read_slots(data, raws, a.seed, base)
    sig = [seed[i] for i in seed_slots]
    print("种子 vtable 0x%08X：槽 %s = %s" % (a.seed, seed_slots, [hex(x) for x in sig]))

    fam = []
    for start, col in vts:
        sl = read_slots(data, raws, start, base)
        if len(sl) <= max(seed_slots):
            continue
        if all(sl[i] == sig[k] for k, i in enumerate(seed_slots)):
            fam.append((start, col, sl))
    print("\n共享这些槽位的 vtable 数: %d" % len(fam))
    for start, col, sl in fam[:a.max]:
        name = td_name(data, raws, cols[col][0])
        print("  vtable 0x%08X  slots=%d  name=%-40r  extra=%s"
              % (start, len(sl), name,
                 [hex(x) for x in sl[len(seed_slots):]][:6]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
