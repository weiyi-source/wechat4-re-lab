# -*- coding: utf-8 -*-
"""_callgraph.py —— 建全局 call 索引 + 从锚点做反向 BFS，划出「消息子系统」

为什么：位移索引是类无关的（很多类字段恰好同偏移），只有调用图能划出
「从已知消息函数可达」的真实边界。

产物：_cache_callers.pkl
  { "caller": int32[] 按 callee 排序, "callee": int32[] 排序, "funcs": (begins, ends) }

用法：
  python _callgraph.py --build                 # 建索引（一次，约 5-15 秒）
  python _callgraph.py --from 0xA8DEB0,0x38B7E50,0x1789480 --depth 2
"""
import os
import pickle
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

import numpy as np

import findref as fr

DLL = fr.DEFAULT_DLL
IB = 0x180000000
HERE = os.path.dirname(os.path.abspath(__file__))
CACHE = os.path.join(HERE, "_cache_callers.pkl")


def build():
    secs = fr.parse_sections(DLL)
    sec = fr.code_section(secs)
    text_rva = sec["rva"]
    size = sec["rsize"]
    CH = 8 * 1024 * 1024
    callers, callees = [], []
    with open(DLL, "rb") as f:
        mm_data = f.read()
    for base in range(0, size, CH):
        n = min(CH, size - base)
        if n < 8:
            break
        raw = mm_data[sec["raw"] + base: sec["raw"] + base + n]
        buf = np.frombuffer(raw, dtype=np.uint8)
        idx = np.nonzero(buf[:-4] == 0xE8)[0]
        if idx.size == 0:
            continue
        b1 = buf[idx + 1].astype(np.int64)
        b2 = buf[idx + 2].astype(np.int64)
        b3 = buf[idx + 3].astype(np.int64)
        b4 = buf[idx + 4].astype(np.int64)
        rel = b1 | (b2 << 8) | (b3 << 16) | (b4 << 24)
        rel = np.where(rel >= 2 ** 31, rel - 2 ** 32, rel).astype(np.int64)
        pos = idx.astype(np.int64) + base
        tgt = pos + 5 + rel + text_rva
        ok = (tgt >= text_rva) & (tgt < text_rva + size)
        callers.append((pos[ok] + text_rva).astype(np.int32))
        callees.append(tgt[ok].astype(np.int32))
    caller = np.concatenate(callers) if callers else np.zeros(0, np.int32)
    callee = np.concatenate(callees) if callees else np.zeros(0, np.int32)
    order = np.argsort(callee, kind="mergesort")
    caller = caller[order]
    callee = callee[order]
    print("call 指令 %d 条，涉及被调用目标 %d 个" % (len(callee), len(np.unique(callee))))
    return {"caller": caller, "callee": callee, "funcs": fr.load_funcs(DLL)}


def callers_of(data, target):
    callee = data["callee"]
    lo = int(np.searchsorted(callee, target, side="left"))
    hi = int(np.searchsorted(callee, target, side="right"))
    return [int(x) for x in data["caller"][lo:hi]]


def bfs(data, anchors, depth=2):
    begins, ends = data["funcs"]
    fi = fr.FuncIndex(begins, ends)
    seen_funcs = set()
    frontier = list(anchors)
    for _ in range(depth + 1):
        nxt = []
        for rva in frontier:
            fb, _fe = fi.get(rva)
            if fb is None or fb in seen_funcs:
                continue
            seen_funcs.add(fb)
            for c in callers_of(data, fb):
                cb, _ = fi.get(c)
                if cb is not None and cb not in seen_funcs:
                    nxt.append(cb)
        frontier = nxt
    # 把锚点自身也算进去
    for rva in anchors:
        fb, _ = fi.get(rva)
        if fb is not None:
            seen_funcs.add(fb)
    return seen_funcs, fi


def main():
    if "--build" in sys.argv or not os.path.exists(CACHE):
        data = build()
        with open(CACHE, "wb") as f:
            pickle.dump(data, f, protocol=4)
        print("已写入 %s（%.1f MB）" % (CACHE, os.path.getsize(CACHE) / 1048576))
    else:
        with open(CACHE, "rb") as f:
            data = pickle.load(f)
    if "--from" not in sys.argv:
        return 0
    arg = sys.argv[sys.argv.index("--from") + 1]
    anchors = [int(x, 0) for x in arg.split(",")]
    depth = 2
    if "--depth" in sys.argv:
        depth = int(sys.argv[sys.argv.index("--depth") + 1])
    funcs, fi = bfs(data, anchors, depth)
    print("锚点 %s 深度 %d 反向可达函数：%d 个" % ([hex(a) for a in anchors], depth, len(funcs)))
    # 与位移索引求交（若存在）
    mi = os.path.join(HERE, "_cache_memindex.pkl")
    if os.path.exists(mi):
        with open(mi, "rb") as f:
            md = pickle.load(f)
        fd = md["func_disp"]
        sig = {0x0C, 0x18, 0x38, 0x58, 0x180}
        strong = [f for f in funcs if f in fd and sig <= fd[f]]
        print("其中同时访问消息特征位移 {0xC,0x18,0x38,0x58,0x180} 的：%d 个" % len(strong))
        for f in sorted(strong)[:15]:
            e = fi.get(f)[1]
            print("  0x%X size=0x%X  %s" % (f, e - f, sorted(hex(x) for x in fd[f])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
