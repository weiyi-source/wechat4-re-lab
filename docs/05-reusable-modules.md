# 05 · 可复用工具与函数模块

> 这套工具的目标是：**在 1.7GB 空闲内存的机器上，也能分析 204MB、51 万函数的 DLL**。
> 思路是「脚本化 + 按需加载 + 结果缓存」，而不是把目标塞进 IDA/Ghidra。

依赖：`pefile` / `capstone`（可选 `numpy`）。

---

## 1. 基础库 `wxre.py`

### 1.1 PE 与节表

```python
import wxre as w

p = w.pe("Weixin.dll")               # pefile 实例（带缓存）
secs = w.sections(p)                 # [{name, rva, vsize, raw_off, raw_size}, ...]
off = w.rva_to_off(p, 0x196D290)     # RVA → 文件偏移（用节表，别硬编码）
data = w.read_rva(p, 0x196D290, 16)  # 按 RVA 读字节
```

> 经验值（**同一 DLL 上成立，换版本先复核**）：
> `.text/.rdata`：`file = rva - 0xC00`；`.data`：`file = rva - 0x1200`。

### 1.2 函数表（`.pdata`）

```python
funcs = w.build_funcs(p, path)       # (begins, ends) 两个数组，带缓存
idx = w.find_func(funcs, 0x196D290)  # 该 RVA 属于哪个函数
```

⚠️ `.pdata` **不完整**（叶子函数/thunk 缺记录）。所以还有「字节形态判断」：

```python
# 判断某 RVA 看起来是不是"一段代码"：可读区 + 前几条指令能连续解码
def look_like_code(p, rva, n=6): ...
```

### 1.3 字符串表

```python
strings = w.build_strings(p, path, minlen=4)   # {rva: "text"}，带缓存
si = w.StrIdx(strings)                          # 支持按 RVA 二分查
w.str_at(strings, rva)                          # 该 RVA 处的字符串
```

### 1.4 引用扫描（注意：4.x 里对关键字符串基本 0 命中）

```python
w.find_rip_xrefs(p, path, [0x9071398])   # lea rip-relative 引用
w.find_calls(p, path, [0x196D290])       # call rel32 引用
```

> 微信 4.x 隐藏了 vtable 与关键字符串的引用，**不要把 xref 当唯一手段**。
> 换成：调用图 + 位移签名求交、运行期观察（见 docs/04）。

### 1.5 反汇编

```python
code = w.dis(p, path, funcs, strings, 0x196D290, length=0x400, max_insn=200)
print(code)   # 带注释：函数边界 / 字符串 / 调用目标
```

---

## 2. 独立脚本

### 2.1 `findref.py`：三种扫描

```powershell
python findref.py calls 0x196D290 --limit 20          # 谁调用了它（反向）
python findref.py refs 0x9126488 --limit 200          # 谁按值引用了这个地址（vtable 等）
python findref.py disp 0x180 --limit 50               # 谁访问了 +0x180 位移
```

实现：mmap + 8MB 分块 + int32 模运算扫描，**峰值内存 <100MB**
（对比：早期 `find_rip_xrefs` 的 numpy 实现峰值 >2GB，把虚拟机饿死过）。

### 2.2 `dis_around.py`：不怕边界缺失的强制反汇编

`.pdata` 没记录的地方（导出表/OEP/手写跳板）也能看：

```powershell
python dis_around.py 0xA8DEB9 192
```

做法：从 `RVA-64` 到 `RVA` 逐个尝试作为起点反汇编，选**某条指令边界刚好落在目标 RVA**
的那个起点，从而保证目标那条指令显示正确。

### 2.3 `callgraph.py`：调用图（性价比最高）

```powershell
python callgraph.py --build                          # 建库，约 5-15 秒
python callgraph.py --from 0xA8DEB0,0x38B7E50 --depth 2
```

* 产物：`_cache_callers.pkl`（约 200 万条 call 关系）
* 用途：从锚点做正/反向 BFS，圈出子系统闭包（depth 2 通常几十~几百个函数）

### 2.4 `memindex.py`：内存操作数位移索引

```powershell
python memindex.py            # 全量建（1-3 分钟，重活）
python memindex.py --verify   # 自检：必须命中 0xA8DEB0 的已知访问
```

* 逐指令反汇编提取 `[reg+disp]` 的 disp 集合（**能正确处理 disp8**，byte-pattern 做不到）
* 用途：按结构位移签名找「同一类的消费者」
* ⚠️ 建库期间虚拟机可能时钟滞后，**跑完测一次时钟，>10s 滞后就停手**

### 2.5 `extract_wechat.py`：安装包解包

见 `docs/02-unpack-and-version-profile.md`。

---

## 3. 推荐工作流

```
① 解包得到 Weixin.dll（extract_wechat.py）
② 先验证工具链：用参照版本 known profile 跑一遍（seq 字节、vtable 槽、硬关系）
③ 新版本定位：
     callgraph --build → 从已知锚点 BFS → 闭包
     memindex → 位移签名求交 → 候选收敛
     findref calls/refs → 交叉验证
     dis_around / wxre dis → 反汇编确认
④ 运行期：
     先 IAT hook 少量 API 定位流程（wxtrace.cpp 为例）
     再考虑单一 call 点 hook（绝不在热路径做重活）
⑤ 实机验证 + 写文档（坐标/证据/验证方式三件套）
```

---

## 4. 插件示例 `plugin-examples/wxtrace.cpp`

一个「只读探针」的规范写法（**可当模板**）：

* 只替换主 exe / `Weixin.dll` 的 IAT 项（不改代码段、不需要 trampoline）
* 记录 `模块名+0xRVA`、关键参数，随后立即转发原函数
* 日志有上限；hook 内不分配、不加锁、不写文件（只 WriteFile 到预开句柄）
* 支持 `CreateFileW` / `GetClipboardData` / `SetClipboardData`
* 用 `#pragma` 之外的方式避免递归（`InterlockedCompareExchange` 重入标志）

构建：

```powershell
build_wxtrace.bat      # MSVC x64，必须 /guard:cf（微信开着 CFG）
```

> ⚠️ 任何注入 DLL 都要先在**不触发业务流程**的状态下验证无副作用；
> 我们有过一次触发后虚拟化层直接 guru meditation 的经历（只能重启 VM）。

---

> 合规提醒：本文仅用于学习研究与互操作性分析，禁止用于他人账号自动化、批量营销/骚扰或任何违法用途。完整条款见 [`DISCLAIMER.md`](../DISCLAIMER.md) 与 [`docs/18`](18-compliance-and-legal.md)。
