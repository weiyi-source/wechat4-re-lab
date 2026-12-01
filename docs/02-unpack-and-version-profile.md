# 02 · 微信 4.x 安装包解包与版本定位

> 目标：从**官方安装包**里安全取出 `Weixin.dll`，确认它就是目标版本，
> 并建立「RVA ↔ 文件偏移」的可靠换算，为后续静态分析打地基。

---

## 1. 安装包结构（实测 4.2.0.12 / 4.2.0.53 同形）

微信 Windows 安装包 = **PE32 NSIS stub + 尾部内嵌一份完整的 raw 7z 载荷**。

```
WeChatWin.exe
├── 0 .. 0x1B89DF         PE32 NSIS stub（安装器本体，NEVER 运行它）
└── 0x1B89DF .. EOF       完整的 7z 归档（raw，非标准 7z 文件头位置）
```

* 载荷起点判定：在 overlay 里找 **7z 起始头** `37 7A BC AF 27 1C`，
  再校验紧随其后的 **CRC32（StartHeaderCRC）**；校验通过即起点正确。
* 切片出一个 `.7z` 文件后用 7-Zip 解包即可，**不需要执行安装器、不需要联网**。
* 解出来的 `Weixin.dll` 用 Windows 的 Authenticode 校验应显示 **Tencent 数字签名 Valid**
  （解包不改文件字节，签名天然有效）。

工具：`tools/extract_wechat.py`

```powershell
python tools/extract_wechat.py --installer "WeChatWin_4.2.0.53.exe" --out out/
# 输出：out/Weixin.dll、out/Weixin.exe、report.json（大小/PE 头/签名信息/哈希）
python tools/extract_wechat.py --probe-only --installer "WeChatWin.exe"
# 只分类安装包结构，不解包
```

> 脚本策略是「定位载荷 → CRC 校验 → 7z 解包 → 递归找 Weixin.dll」，
> 失败时回退「让 7z 直接解 NSIS」。全程不执行安装器。

---

## 2. 版本画像（Profile）

### 4.2.0.53（本项目主目标，实测）

| 项 | 值 |
|---|---|
| `Weixin.dll` 大小 | **204,154,920** 字节 |
| `SizeOfImage` | **0xC32A000**（= 204,644,352） |
| `ImageBase` | 0x180000000 |
| 段布局 | `.text` / `.rdata` 的 `file = rva - 0xC00`；`.data` 的 `file = rva - 0x1200` |
| 函数表 | `.pdata` 约 515,000 条（**有大量叶子函数/thunk 没有记录**，见 §4） |

### 4.2.0.12（参照版，有公开 profile，用来验证工具链）

| 项 | 值 |
|---|---|
| `Weixin.dll` 大小 | 205,932,072 |
| `SizeOfImage` | 0xC4DB000 |
| 用途 | 先用它的已知坐标验证自己的工具/脚本，再去定新版本 |

### 两个版本的关键坐标对照

| 符号 | 4.2.0.12 | 4.2.0.53 |
|---|---|---|
| `Send` | 0x1A13470 | **0x196D290** |
| `TextCtor` | 0x78D5C0 | **0x775600** |
| `Factory`（params 装配） | 0x0F910 | **0x0F590** |
| `OwnerTable` | 0x912D1A8 | **0x91263F8** |
| `MessageTable` | 0x912D238 | **0x9126488** |
| `SenderTable` | 0x93F5098 | **0x93DFFB8** |
| `ImageCtor` | 0x1AC5D80 | **0x1A0D3E0** |
| `Allocate` / `Free` | 0x76A53BC / +0x44 | **0x776931C / 0x7769360** |

---

## 3. 定位方法（换版本照做）

### 3.1 先验证工具链（用参照版本）

拿 4.2.0.12 已知 profile 跑一遍自己的校验脚本，必须全部命中：
`Send` 序言、`*(SenderTable+16) == base+SendRva`、三对 owner/message 表相差 0x90。

### 3.2 新版本上的四类证据

1. **字节签名**：函数的完整/序言字节在目标 DLL 里搜；注意**必须覆盖所有对齐位置**
   （用 `find_all_bytes` 的逐位置扫描，别用 numpy reshape 的 stride 技巧——会漏 3/4 位置）。
2. **集群对齐**：同族 4 个兄弟函数的相对偏移序列应与参照版一致。
3. **反汇编确认**：命中候选后必须看入口/关键指令
   - `TextCtor`：`lea rax,[rip+…]` → `mov [rsi],rax`（写 vtable）→ 初始化 `+0x758` 串
   - `Factory`：保存 rcx/rdx/r8/r9 → 写 `[rsi+0x48]`、`[rsi+0x88]`
4. **硬关系反推**：
   - `MessageTable` = `lea` 的 `next_ip + disp`
   - `OwnerTable` = `MessageTable - 0x90`
   - 在 `.rdata` 找指向 `Send` 的指针（唯一一处），按「它是 slot[2]」反推 `SenderTable`

### 3.3 vtable 合法性检查

`MessageTable` 前 6 槽应全部指向代码；`OwnerTable` 应是微型函数
（`xor eax,eax; ret` / `lea rax,[rcx+8]; ret` 这种引用计数块）。

> ⚠️ 判断「是不是代码」**不要用 `.pdata` 是否包含该 RVA**：
> 微信有大量叶子函数/thunk 没有 `.pdata` 记录，会把合法 vtable 误判成非法。

---

## 4. RVA ↔ 文件偏移（最容易错的一步）

优先级：**用 `pefile` 按节表换算**。

```python
import pefile
pe = pefile.PE("Weixin.dll", fast_load=True)
def rva_to_off(rva):
    for s in pe.sections:
        size = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + size:
            d = rva - s.VirtualAddress
            if d < s.SizeOfRawData:
                return s.PointerToRawData + d
    return None
```

本镜像的经验值（**仅在同一 DLL 上成立，换版本先复核**）：

```
.text   : file = rva - 0xC00
.rdata  : file = rva - 0xC00
.data   : file = rva - 0x1200
```

两个血泪教训：

* 把 `.rdata` 写成 `file = rva + 0xC00` → 读出高熵数据，误以为找到 vtable
* **VA / RVA 混淆**：查「某指令属于哪个函数」时传给索引的必须是 `RVA = insn_addr - ImageBase`，
  传 VA 会让所有命中归到「函数 0x0」

> 每次换算完，用**一个已知锚点**（如消息 vtable `0x9071398` 的字节）自检一遍再往下走。

---

## 5. 字符串与引用扫描（4.x 的特殊坑）

* 字符串本身是**明文**（`.rdata` 里能搜到 `GetSessionList`、`session_list` 等）
* 但对它们的**引用被隐藏**：对已知字符串 RVA 做 `lea`/`p64`/`p32`/`movabs` 扫描，实测 **0 命中**
* 同理：vtable 地址的静态引用也几乎 0 命中

⇒ 结论：**不要指望「字符串 xref」这种常规套路**。改用：

1. 调用图 + 位移签名求交（找业务函数）
2. 运行期观察（IAT hook 少量 API / 单一 call 点 hook）
3. 已知坐标的硬关系反推（vtable 槽、ctor 里的 lea）

---

## 6. 一句话总结

> 解包靠「找 7z 头 + CRC」，版本定位靠「参照版验证工具链 + 集群对齐 + 反汇编/硬关系三重证据」，
> 换算靠 pefile，字符串 xref 在 4.x 基本报废。

---

> 合规提醒：本文仅用于学习研究与互操作性分析，禁止用于他人账号自动化、批量营销/骚扰或任何违法用途。完整条款见 [`DISCLAIMER.md`](../DISCLAIMER.md) 与 [`docs/18`](18-compliance-and-legal.md)。
