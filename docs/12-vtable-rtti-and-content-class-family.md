# 12 · vtable / RTTI 静态分析 与「消息内容类家族」

> 目标版本：微信 **4.2.0.53**（`Weixin.dll` 204,154,920 B，`ImageBase=0x180000000`，`SizeOfImage=0xC32A000`）。
> 本文是 docs/08 §6.10「静态线：vtable 派发点」的执行结果：全部静态，零注入。
> 配套工具：`tools/rtti_vtable_scan.py`、`tools/vtable_family.py`。

---

## 1. MSVC x64 的 RTTI 布局（本文件实测）

```
vtable 起点 V 处的内存：
   [V - 8] : 指向 COL 的绝对 VA（不是 RVA！实测 = ImageBase + COL_RVA）
   [V + 0] : &Class::vfunc0
   [V + 8] : &Class::vfunc1 ...

COL（RTTICompleteObjectLocator，24 字节，全部小端 dword）：
   +0x00 signature = 1
   +0x04 offset
   +0x08 cdOffset
   +0x0C pTypeDescriptor        ; RVA
   +0x10 pClassHierarchy        ; RVA
   +0x14 pSelf                  ; RVA，必须 == COL 自己的 RVA（识别 vtable 的硬判据）

TypeDescriptor：
   +0x00 pVFTable(8) +0x08 spare(8) +0x10 name[]   ; name 是 .?AV... 修饰名
ClassHierarchyDescriptor：
   +0x00 signature  +0x04 attributes  +0x08 numBaseClasses  +0x0C pBaseClassArray
```

实测校验（两个已知 vtable）：

| vtable | COL | pSelf 自洽 | CHD | TD |
|---|---|---|---|---|
| `0x93AFC08`（图片消息对象）| `0x93AFC40` | ✅ | `0x93AFC58` | `0xB58D730` |
| `0x9126488`（文本消息对象）| `0x91264C0` | ✅ | `0x91264D8` | `0xB4987B0` |

---

## 2. 全文件统计：36,655 个 vtable，其中 3.5 万个类名被加密

用「`vtable-8` 指向自洽 COL」扫全文件（`tools/vtable_family.py --stats`）：

```
合法 vtable 数: 36655      COL 数: 36656
类名明文可读（Skia / ICU / std 等第三方库）: 1042
类名不可读（<encrypted:xx xx xx …>）      : 35613   ← 微信自家类
```

**微信自家类的 TypeDescriptor 名字是加密的**：`TD+0x10` 起是随机字节，不是 `.?AV...`。
扫描到的 1316 条明文 `.?AV` 修饰名全部来自 Skia / ICU / std 等静态链接的第三方库。

⇒ **"靠类名认类"这条路对微信自家类走不通**（这是反逆向处理）。
但 RTTI 的**结构关系**（COL 自洽、CHD 基类数组）仍然可用；结合「槽位共享」可以恢复继承家族。

> 注意：这与"微信隐藏 vtable 地址引用"（见 `下一批逆向目标.md` 的历史结论）是两件不同的事：
> **vtable 内容**（槽位里的函数指针）是明文的绝对 VA，可以扫；
> **谁使用了 vtable 地址**（构造点）才是被隐藏的。

> **2026-12-01 更正**：上面这句"引用被隐藏"的原始结论**已作废** —— 当时用的是坏掉的
> `findref.py refs`（RVA/VA 混用 + off-by-3，恒 0 命中）。修复后 `refs` 能正常命中
> （例如本文件提到的 registry vtable `0x92168B8` 有 2 处引用）。工具 bug 与修法见
> `docs/06-pitfalls.md` §A5。**结论：微信并没有隐藏 vtable 地址引用，构造点可以用 refs 找。**

---

## 3. 修正一处历史坐标：`SessionManager::Service` 的 vtable 起点

docs/08 / `下一批逆向目标.md` 里写「`0x95F4FD0` 是 vtable，`0x2A72440`(发送路径) 是 slot[2]」。
实测 `[0x95F4FD0-8]` 处没有 COL，而 `[0x95F4FD8-8] = 0x95F4FD0` 恰好是 COL 指针：

```
对 0x95F4FD0 取 vtable-8：读到的是 0x1895F56C0（= 0x95F56C0 的 VA）→ 这才是 COL 指针
COL 0x95F56C0: sig=1, pSelf=0x95F56C0 ✅
真实 vtable 起点 = 0x95F4FD8
  [0] 0x2AC9E00
  [1] 0x2A72440   ← 发送路径（不是 slot[2]）
  [2] 0x24DF40
  [3] 0x2A82060
  [4] 0x35660
```

⇒ 之前把「COL 指针所在的那个 qword」当成了 slot[0]，整体错位一格。
（`0x95F4FD0` 里存的 `0x1895F56C0` 是 `base + 0x95F56C0`，正是 COL 的 VA。）

---

## 4. 消息内容类家族：30 个类，共享 3 个基类槽

**思路**：MSVC 的单继承派生类 vtable 会保留基类虚函数的**槽号**，
所以「槽[1]=`0x775B80`、槽[2]=`0x775B90`、槽[3]=`0x16A30`」就是这族内容的共同基类签名。
以图片 vtable `0x93AFC08` 为种子做聚类（`tools/vtable_family.py --seed 0x93AFC08 --slots 1,2,3`）：

```
共享这些槽位的 vtable 数: 30
```

这 30 个 vtable = **30 种消息内容类**（文本、图片、语音、视频、表情、链接……）。
按"还共享哪些槽"可以继续分亚族：

| 亚族特征槽（除 1/2/3 外）| 类数 | vtable（示例）|
|---|---|---|
| `0x1A0A600` + `0x1A0A7F0` | 5 | `0x9126618` `0x9600DE8` `0x968E128` `0x9957A88` `0x9E14988` |
| `0x1A10D20` + `0x1A10F10`（8 槽）| 17 | `0x91D2918` `0x93FBF38` `0x955C548` `0x964C3C8` `0x965CEE8` `0x97D26A8` `0x9957938` `0x9A2BD28` `0x9B06768` `0x9B2EF38` `0x9B2F088` `0x9BA8908` `0x9BEC708` `0x9BEC858` `0x9BEC9A8` `0x9BECAF8` `0x9BECC48` |
| 同上但 slot[4]=`0xBB8ED0`、slot[7]=`0xBB8F30` | 2 | `0x91D2A28` `0x964C4D8` |
| **图片三兄弟**（7 槽）| 3 | `0x93AFC08` `0x93AFD48` `0x93AFE88` |
| `0x1A050D0`（8 槽）| 2 | `0x93F30A8` `0x93F31F8` |
| 文本（7 槽）| 1 | `0x9126488`（slot[4]=`0x775BA0`，slot[5]=`0x1A0CE70`，slot[6]=`0x1A0D060`）|

### 图片三兄弟的完整槽位

| vtable | slot[0] | [1] | [2] | [3] | [4] | [5] | [6] |
|---|---|---|---|---|---|---|---|
| `0x93AFC08` | `0x1834940` | `0x775B80` | `0x775B90` | `0x16A30` | `0x18348E0` | `0x1A0E280` | `0x1A0E470` |
| `0x93AFD48` | — | `0x775B80` | `0x775B90` | `0x16A30` | `0x1835210` | `0x1A0FDC0` | `0x1A0FFB0` |
| `0x93AFE88` | — | `0x775B80` | `0x775B90` | `0x16A30` | `0x18356F0` | `0x1A10640` | `0x1A10830` |

对这三组虚方法做了入口反汇编（各前 14 条）：

* slot[4]（`0x18348E0` / `0x1835210` / `0x18356F0`）：`push rsi; sub rsp,0x40`，
  调用紧邻的 `0x1834AB0` / `0x1835300` / `0x18357E0` 后把 **16 字节**结果写到 `[rdx]`
  —— 与图片对象 copy-ctor（`0x1834BC0`）在同一代码区，**是"取/克隆 16 字节字段"类方法**，
  不是"从文件构造对象"。
* slot[5] / slot[6]：都先 `call 0x1877B16C4` 拿一个带 `std::string` 的全局对象，
  再用 RIP-relative 常量串做比较/拼路径 —— **账号/目录相关**（与
  `xwechat_files\<wxid>_<hash>\msg\attach\...` 的附件目录语义吻合）。

⇒ 图片类的虚方法里**没有"按本地路径创建图片消息"的入口**；这条线到此为止（见 §6）。

---

## 5. 修正一处历史推断：`0x23D3xxx` 不是虚方法

docs/08 §6.10 把 `0x23D3150 / 0x23D3390 / 0x23D35F0 / 0x23D3AB0 / 0x23D3E70 / 0x23D4220`
推断为「同一虚接口的不同实现」。本次用两种编码各查一遍：

| 查找方式 | 结果 |
|---|---|
| 8 字节绝对 VA（`base+rva`）作为 vtable 槽 | **0 处**（6 个函数全部 0）|
| 4 字节 RVA | 每个 2–3 处，全部落在 `.pdata` 的 RUNTIME_FUNCTION 记录里（begin/end rva），**不是 vtable 槽** |

⇒ 它们**不是虚方法**，而是**普通函数**（被直接 call）。
docs/08 §6.10 的结论应修正为：这 6 个函数是直接调用的「按类型构造内容对象」的普通函数，
它们共同调用 `0x618130`（构造内容对象包装器）。"按路径挂图入口不在这族里"的结论不变。

---

## 6. 结论与下一步

1. **类名加密** ⇒ 不能靠名字找类；但 vtable 签名/槽位共享能可靠地恢复**类家族**（本文 §4）。
2. **图片三兄弟**的虚方法是 clone/路径类，不是"从文件造消息"；
   "从本地文件创建图片消息"的工厂仍是普通函数，需继续从
   `0x1A0D3E0`（图片 ctor）的 8 个调用点（`0x2DC6030` / `0x2DCD0C0` 等）里找。
3. 运行期可以**零成本**用 vtable 指针认对象类型（例：`*(void**)obj == base + 0x93AFC08`
   即图片消息对象），比按字段猜更可靠——这对收消息/hook 侧有直接用处。
4. 本文件两个工具已在仓库 `tools/` 中，换版本后重新跑即可复现全部统计。

---

## 7. 复现命令

```powershell
# 全量统计（36,655 / 1,042 两个数字）
python tools/vtable_family.py <Weixin.dll> --stats

# 解一个 vtable（COL/TD/槽位）
python tools/vtable_family.py <Weixin.dll> --dump 0x93AFC08

# 以图片 vtable 为种子，找出同基类的全部 vtable（30 个）
python tools/vtable_family.py <Weixin.dll> --seed 0x93AFC08 --slots 1,2,3

# 某函数落在哪些 vtable（0x23D3xxx 会得到 0）
python tools/rtti_vtable_scan.py <Weixin.dll> func 0x23D3150 0x23D3390
```

---

## 8. R163 修正：表情消息（type 0x2F）的自有字段不是 md5

R162 曾推测表情内容类 `body+0x758..0x77F`（0x28 字节）是「md5 + 来源」区。R163 静态复检修正：

* `body+0x758` / `body+0x768` 是**两个 `shared_ptr`（16 字节控制块）**，不是 md5 数组：
  克隆函数 `0x18357E0` 对 `+0x758/+0x760`、`+0x768/+0x770` 做引用计数 +1 与 raw/ctrl 拷贝，
  析构 `0x1835750` 释放两个控制块。
* `body+0x778` / `body+0x77C` = `gif_width` / `gif_height`（u32）。
  表情内容类 pb schema 注册函数 `0x1A10460` **只注册了这两个字段**，没有 string/md5 字段。
* 微信自己发 0x2F 的实现 = `0x56DE020`（caller `0x56D9EC0+0xE76`）：
  `call 0x1B59990`（工厂，owner 0x790）→ `mov dword [body+0x118], 0x2F` →
  写 `body+0x778` gif 尺寸 → 把上层 **MessageRecord shared_ptr 拷进 `body+0x120`** →
  写 `+0x0B0` 目标。**全程不写 `+0x758/+0x768`** ⇒ md5/内容随 `+0x120` 的 record 走。
* 新坐标：payload 类 `EmoticonDataInfo`（body vtable `0x94DB6D8` / owner `0x918C9E8` / 对象 0x1F8），
  字段名 `md5_`/`type_`/`emoticon_size_`/`emoticon_offset_`/`thumb_size_`/`thumb_offset_`。
* **结论**：只构造内容对象会发出**空表情**；要发真表情必须带 MessageRecord / EmoticonDataInfo
  （或克隆已有表情消息的 record），复杂度高于图片（图片的 `image_data` 会由发送管线自动上传）。

> 复现命令（宿主静态，零注入）：
> `python tools/dis_around.py 0x1B67E30 320`、
> `python tools/dis_around.py 0x56DE020 640`、
> `python tools/findref.py refs 0x93AFE88 --limit 20`。

---

> 合规提醒：本文仅用于学习研究与互操作性分析，禁止用于他人账号自动化、批量营销/骚扰或任何违法用途。完整条款见 [`DISCLAIMER.md`](../DISCLAIMER.md) 与 [`docs/18`](18-compliance-and-legal.md)。
