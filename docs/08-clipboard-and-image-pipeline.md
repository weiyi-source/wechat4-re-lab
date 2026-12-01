# 08 · 剪贴板与图片链路追踪（OLE 槽 hook）

> 2026-12-01 晚 · 本文件记录「发图片」逆向的最新实测结果。
> 结论：微信 4.x 的 UI 是**静态链接的 Qt**，剪贴板走 **OLE**；
> 「图片粘贴」与「文件对话框选图」最终走**同一组内部函数**，
> 我们已经在这些函数上拿到运行期调用栈与调用点坐标。

---

## 1. 为什么之前找不到剪贴板调用点

| 尝试 | 结果 |
|---|---|
| hook `Weixin.exe` / `Weixin.dll` 的 **IAT** 里的 `GetClipboardData` | **NOT FOUND**（两处都没有） |
| 查进程模块列表找 Qt DLL | **没有 `Qt5Core/Qt5Gui`** —— Qt 被静态链接进 `Weixin.dll`/`Weixin.exe` |
| 静态解析导入表 | `Weixin.dll` 的**延迟导入**里有 **`OleGetClipboard` / `OleSetClipboard` / `OleFlushClipboard` / `OleIsCurrentClipboard`**（ole32）→ 走 **OLE 剪贴板** |

⇒ 结论：**不要找 `GetClipboardData`**，要找 **`OleGetClipboard`/`OleSetClipboard`**。

---

## 2. 静态：OLE 剪贴板的 delay-import 槽

从 `Weixin.dll` 的 delay-import 表解出（本机 4.2.0.53）：

| 函数 | index | delay-IAT 槽 RVA |
|---|---|---|
| `OleFlushClipboard` | 13 | `0xBB69FF8` |
| `OleGetClipboard` | 14 | **`0xBB6A000`** |
| `OleInitialize` | 15 | `0xBB6A008` |
| `OleIsCurrentClipboard` | 16 | `0xBB6A010` |
| `OleSetClipboard` | 17 | **`0xBB6A018`** |
| `OleUninitialize` | 18 | `0xBB6A020` |

槽里存的是 **delay-load thunk 的绝对地址**（文件里 = `ImageBase + thunkRVA`，
例如 `OleGetClipboard` → `0x78070F9`）。

调用方用 **`call qword ptr [rip+disp]`（`FF 15`）** 间接调用这些槽。
扫 `.text` 里所有 `FF 15` 并算目标 RVA，命中 13 处，**全部集中在 `0x25E2xxx–0x25E3xxx`**：

| 调用点 RVA | 目标 | 说明 |
|---|---|---|
| `0x25E2553` | OleGetClipboard | 所在函数 **`0x25E2530`（size 0x198）** = 取剪贴板数据对象 |
| `0x25E2994/29C5/3212/3F1E` | OleIsCurrentClipboard | 剪贴板所有权查询 |
| `0x25E2A89` | OleFlushClipboard | 刷新 |
| `0x25E3BA5/BB6/BF1/C25` | OleSetClipboard | 所在函数 **`0x25E3260`（size 0xC65）** = 设置剪贴板 |

⇒ 这一簇就是 **Qt 的 Windows 剪贴板实现**（静态链接进 `Weixin.dll`）。

> 静态到此为止：这些包装函数是 **Qt 虚函数**，`call rel32` 扫描 0 命中
> （调用来自 vtable 间接跳转）。要往上走必须运行期。

---

## 3. 运行期：数据槽 hook（不改代码段，不用 trampoline）

做法（`plugin-examples/wxtrace3.cpp` 同思路）：

1. 拿到 `Weixin.dll` 基址
2. `VirtualProtect` 把 delay-IAT 槽改成可写
3. 记下槽原值（thunk VA）→ 把槽改成我们的函数
4. 我们的函数里用 **`RtlCaptureStackBackTrace`** 记录完整调用栈（模块名+RVA），
   然后调用原 thunk（delay-load helper 会正常解析并调用真正的 OLE 函数）

**优点**：只改 `.data` 一个指针，不碰代码段、不需要指令级 trampoline，也不影响其它调用。
实测注入 + 触发后微信稳定（窗口/进程数不变）。

---

## 4. 拿到的调用栈（关键证据）

### 4.1 文本粘贴（Ctrl+F 搜索框 → Ctrl+V）

```
#1 Weixin.dll+0x25E2559   ← Qt 剪贴板包装（OleGetClipboard 调用点）
#2 Weixin.dll+0x4CD71D9   ← Qt 内部
#3 Weixin.dll+0x4CD57E4   ← Qt 内部
#4 Weixin.dll+0x1354608 / 0x1352F8D / 0x1354D18   ← 微信层「粘贴处理」
...
```

对应的函数边界：

| RVA | 所属函数 | 大小 |
|---|---|---|
| `0x25E2559` | `0x25E2530` | 0x198 |
| `0x4CD71D9` | `0x4CD71B0` | 0x1AE |
| `0x4CD57E4` | `0x4CD57C0` | 0x1F7 |
| `0x1354608` | `0x13545E0` | 0x60 |
| `0x1352F8D` | `0x1352F50` | **0x894** ← 疑似「输入框粘贴总处理」 |
| `0x1354D18` | `0x1354CF0` | 0x60 |

### 4.2 图片粘贴（剪贴板放 CF_DIB → Ctrl+V）

8 次 `OleGetClipboard`，帧差异集中在：

| RVA | 所属函数 | 大小 | 备注 |
|---|---|---|---|
| `0x3F107CA` | `0x3F10790` | 0x15C | 图片分支 |
| `0x3F109B9` | `0x3F10980` | 0x114 | 图片分支 |
| `0x3F113E7` | `0x3F11390` | 0xBDD | 图片分支 |
| `0x3F13793/BC` | `0x3F13770` | 0x78 | 小函数 |
| `0x47B0803/824/A02/A3D` | `0x47B07B0` | **0x844** | 公共上层 |
| `0x1354608 / 0x1354D18 / 0x1352F8D` | 同上（文本路径也经过） | | 粘贴总处理 |

---

## 5. 图片真正落盘的位置（CreateFileW 抓到的）

粘贴图片时（`Weixin.dll` IAT 里 hook `CreateFileW`）：

```
Weixin.dll+0xBDA429  \\?\...\xwechat_files\<wxid>_<hash>\temp\InputTemp\<uuid>.png
Weixin.dll+0x541802  ...\temp\InputTemp\<uuid>.png
Weixin.dll+0x5422BA  ...\temp\InputTemp\<uuid>.png
```

对应函数：

| 调用点 | 所属函数 | 大小 | 猜测 |
|---|---|---|---|
| `0xBDA429` | `0xBDA380` | 0x158 | 把剪贴板位图**写成临时 png** |
| `0x541802` | `0x541730` | 0x13A | 按路径**读图片文件**（小工具函数，直接调用者 0 处 → 走函数指针） |
| `0x5422BA` | `0x542200` | 0x161 | 另一个按路径读图工具函数 |

### 文件对话框选图（关键对照实验）

用「文件夹按钮 → 标准对话框 → 输入路径 → Enter」挂图（不发送），
hook 抓到 **同一组函数** 在读我们给的路径：

```
CreateFileW Weixin.dll+0x541802   path=C:/Users/wechat/_test_img4.png
CreateFileW Weixin.dll+0x5422BA   path=C:/Users/wechat/_test_img4.png
CreateFileW Weixin.dll+0x6185E8   path=...\business\InputTemp\2026-12\<uuid>
CreateFileW Weixin.dll+0x618A98   path=...\business\InputTemp\2026-12\<uuid>
```

⇒ **粘贴 与 文件选图 在「读图」这一层汇合**，之后都会生成 `business\InputTemp\<uuid>`。

| 调用点 | 所属函数 | 大小 | 备注 |
|---|---|---|---|
| `0x6185E8` | `0x618580` | 0x137 | 写 business InputTemp |
| `0x618A98` | `0x6186E0` | **0x513** | 大一些，疑似「图片入附件」主流程 |
| `0x6181B0` | `0x6181B0` | 0x2DC | **同时调用上面两个**（+0x2B0 / +0x2BF）→ 高度可疑的「按路径挂图」入口 |

### 已找到的直接调用者

| 被调 | 调用者 | 猜测 |
|---|---|---|
| `0x618580` | `0x6181B0` +0x2B0 / `0x619F20` +0x4 | 写 business InputTemp |
| `0x6186E0` | `0x6181B0` +0x2BF / `0x619040` +0x6BF | 图片入附件 |
| `0xBDA380` | `0xC003D0` +0x6B（size 0x15B） | 粘贴图片落盘 |
| `0x542200` | `0x535A00` / `0x591120`(×2) / `0x14C45E0` / `0x3245C0` / `0x534590` | 通用读图 |

反汇编 `0x6181B0` 的头部显示它更像一个**参数/消息构造器**
（写 `[rcx]`、`[rcx+4]`、`[rcx+8]=2`、`[rcx+0xC]`，分配 0x10 字节并用 `lea rax,[rip+...]`
取字符串表，`mov dword [rsp+0x28], 0x1A`（=26，可能是「图片」类型号））——
与前面分析过的「分发器图片分支」风格一致，但**入口参数语义尚未证实**。

---

## 6. 下一步（最省力的两条）

### 路线 C（推荐）：调用微信自己的「挂图」入口

1. 在 `0x6181B0` / `0x6186E0` 入口做**一次性 inline hook**，记录 `rcx/rdx/r8/r9` 与栈参数；
   配合一次「文件对话框选图」操作 → 拿到真实参数（应该能看到路径 std::string）
2. 用捕获到的上下文对象原样调用该函数、只把路径换成我们自己的图
3. 成功后接 `SendRva`（或直接点一次发送）→ 完成**全原生发图片**

> 风险：inline hook 比数据槽 hook 危险。建议：
> 只 hook 这两个**低频**函数（不是收消息热路径），记录完立刻卸钩；
> 每次注入前先验证无害；做好 VM 崩了重启的心理准备。

### 路线 A（备选）：从「读图工具函数」反推

`0x541730` 的**直接调用者 0 处**（函数指针表） ⇒ 先找 `.rdata` 里指向它的指针表，
再找引用该表的代码。`0x542200` 有 6 个直接调用者，可逐个看它们把 path 从哪来。

---

## 6.5 入口 inline hook 实测（wxtrace5，2026-12-01 18:5x）

在 `0x6181B0`（size 0x2DC）与 `0x46E8910`（size 0x71B，它的 +0xBC 调用 0x6181B0）
入口做 **12 字节 `mov rax,hook; jmp rax` inline hook**（trampoline 复制前 13 / 12 字节，
两个函数头部都是 `push…/sub rsp,…`，无 RIP-relative，安全）。

### 抓到的事实

1. **hook 本身稳定**：注入后微信正常（窗口、进程数不变），能命中并正确转发。
2. `0x6181B0` 在**普通文本/搜索流程**中就会被调用，实测参数：

```
HIT 0x6181B0 a1=… a2=… a3=0 a4=3 a5=… a6=1 a7=0
  arg5: cap=0x7 size=0x0 str=            ← 空 std::wstring（SSO）
  调用栈: #1 Weixin.dll+0x61817B   ← 包装器 0x618130 里那条 call
          #2 Weixin.dll+0x377F7D
          #3 Weixin.dll+0x3778E2
          #4 Weixin.dll+0x191A256
          #5 Weixin.dll+0x392031
          #6 Weixin.dll+0x63C4A3
          #7/#8 Weixin.dll+0x580407C / 0x5803B6E
```

3. ⇒ 之前对 `0x6181B0` 的猜测需要修正：它更像**「构造一个空内容/附件对象」的公共构造器**
   （wstring 为空 + 计数 1 + 模式 0），并不直接接收图片路径。
4. 图片挂载链路（文件对话框）在 `CreateFileW` 层读的是我们的路径（`0x541802/0x5422BA`），
   但入口 hook 显示 `0x6181B0` 在那条链路里**没有**被调用（会话里出现多次 HIT，
   但都不是带路径的那种参数）——说明**真正的挂图入口在别处**，
   要么走 `0x619040` / `0x619F20`（`0x6186E0/0x618580` 的另一批调用者），
   要么通过虚函数派发。

### 下一步（继续）

1. 给 `0x619040`（size 0x757）、`0x619F20`（size 0x14）加同类入口 hook，
   在**文件对话框挂图**时抓参数（这次要保证对话框流程成功：先确认聊天已打开且输入框在）。
2. 或对 `0x541730` 的**间接调用点**下手：它是被 `jmp` thunk 进入的
   （`0x54172B` / `0x5418CB` 有 `jmp 0x541730`），顺着 thunk 找调用方。
3. 拿到「(path, count) → 挂到输入框」的函数后，用捕获的上下文对象原样调用，
   再走 `SendRva` 或点一次发送 → **全原生发图片闭环**。

---

## 6.6 多函数入口 hook 实测（wxtrace6，2026-12-01 19:1x）

给 5 个候选函数做入口 inline hook（transpoline 复制原 prologue，4 寄存器参数转发）：

| 函数 | 大小 | 实测签名/语义 |
|---|---|---|
| `0x618580` | 0x137 | `(rcx = std::wstring* path)`：**按路径打某个附件路径/目录**（内部调 `CreateFileW`）|
| `0x619F20` | 0x14 | 包装器，转发 rcx → 0x618580，`cmp eax,2; setne al` |
| `0x541730` | 0x13A | `(wstring* path, edx=access, r8d=share)`：打开文件（CreateFileW）|
| `0x542200` | 0x161 | `(rcx, rdx, r8d)`：另一个按路径读文件 |
| `0xBDA380` | 0x158 | `(rcx=object, edx)`：把粘贴位图写成 `InputTemp\<uuid>.png` |

### 实测结论

1. `0x618580` 命中的 wstring 全是**附件目录路径**，例如：

```
C:\Users\wechat\Documents\xwechat_files\<wxid>_<hash>\msg\attach\<md5hex>\2026-12\Img
C:\Users\wechat\Documents\xwechat_files\<wxid>_<hash>\msg\attach\<md5hex>\2026-11
```

2. 调用栈非常稳定：

```
#1 Weixin.dll+0x618465   ← 0x6181B0 内部对 0x618580 的 call
#2 Weixin.dll+0x61817B   ← 包装器 0x618130 里对 0x6181B0 的 call
#3 Weixin.dll+0x23D3B32 / 0x23D31C2 / 0x23D3683 / 0x23D3878
#4 Weixin.dll+0x23D3CF6 / 0x23D2EE2
#5 Weixin.dll+0x23D2EE2 / 0x23D21CF
#6 Weixin.dll+0x23D21CF
#7 Weixin.dll+0x23C1512
#8 Weixin.dll+0x392031
#9 Weixin.dll+0x63C4A3
```

⇒ `0x6181B0` 的真实职责是**构造「附件内容对象」**：它接收一个**附件路径**（
`0x6181B0` 的第 5 参 → `wstring`），并让 `0x618580` 确保/创建该附件目录
（`msg\attach\<md5>\<yyyy-mm>\Img`）。上一轮看到的「空 wstring」是构造「非附件类内容」的分支。

3. 这一批调用发生在**打开会话/加载历史图片**时（`#3~#7` 是 `0x23D3xxx` 一族，
   它们就是调用 `0x618130` 包装器的那些「内容构造器」）。
   ⇒ **加载历史附件** 与 **新发附件** 共用同一组构造器，区别只在传入的路径/参数。

### 对「原生发图」的意义

* 找到了「附件内容对象」的构造链：`0x23D3xxx → 0x618130 → 0x6181B0(路径 wstring) → 0x618580/0x6186E0`
* `0x618130` 目前传的是**空 wstring**；要发图，需要传**真实图片路径**并补齐参数
  （`a6=1`、`a7=0` 之外可能还有 flag）
* 下一步：hook `0x23D3xxx` 一族（真正持有「输入路径」的层），在**文件对话框选图**时抓参数；
  或直接对 `0x6181B0` 做「带路径调用」的注入实验（用捕获到的上下文对象 + 我们自己的路径）

---

## 6.7 剪贴板「贴图」完整链路（wxtrace6 实测，2026-12-01 19:2x）

用 wxtrace6（5 入口 hook）配合一次 `CF_DIB + Ctrl+V`，抓到**粘贴图片**的完整内部链路：

```
0xBDA380  (rcx=object, edx=0x2A)             ← 把剪贴板位图写成 temp\InputTemp\<uuid>.png
0x541730  (wstring = ...\temp\InputTemp\<uuid>.png)
    bt: #1 0x5FDD6E8  #2 0x5FDCF49  #3 0x5FE0D96  #4 0x5FE1232
        #5 0x1CB4DE   #6 0xF5A98E   #7 0xF5ADAD   #8 0x63C4A3 …
0x542200  (wstring = 同一个 uuid.png)
    bt: #1 0x5346F2  #2 0xE3412E  #3 0x5FDD944  #4 0x5FDCF49
        #5 0x5FE0D96 #6 0x5FE1232 …
```

### 这些 RVA 属于哪个函数（.pdata 解析）

| RVA | 所属函数 | 大小 | 备注 |
|---|---|---|---|
| `0x5FDCF49` | `0x5FDCDE0` | 0x4BD | 粘贴图片第一层处理 |
| `0x5FDD6E8` / `0x5FDD944` | **`0x5FDD3F0`** | **0x1106** | 粘贴图片核心流程（最大）|
| `0x5FE0D96` | `0x5FE0D70` | 0x2F | 小包装 |
| `0x5FE1232` | `0x5FE11F0` | 0x7D | **疑似「粘贴事件入口」**（很小）|
| `0x1CB4DE` | `0x1CB4A0` | 0x46 | 小包装 |
| `0xF5A98E` / `0xF5ADAD` | `0xF5A960` / `0xF5AD50` | 0xF2 / 0x87 | UI 事件层 |
| `0xE3412E` | `0xE340E0` | 0xE9 | 读图包装 |
| `0x5346F2` | `0x534590` | 0x571 | 通用按路径读文件 |

### 结论与下一步

* **粘贴图片 = `0xBDA380` 落盘 → `0x541730/0x542200` 读回 → `0x5FDD3F0`(0x1106) 处理 → 挂到输入框**
* `0x5FE11F0`（0x7D）是这条链上**最小、最像入口**的函数：下一步给它做入口 hook，
  在 Ctrl+V 时抓 `rcx/rdx`（大概率是输入框/上下文对象 + 粘贴参数）。
  拿到上下文后，就可以「进程内直接调用粘贴处理」→ **不再需要键盘 Ctrl+V**
* 发送环节仍可用现有 `SendRva`（文本）或「一次 Enter 键」；若要做到全原生，
  再 hook 一次真实发送看 `0x196D290` 的调用者栈，找到「把输入框内容装配成消息」的函数。

---

## 6.8 粘贴入口参数捕获与「重放调用」实验（R156，含失败复盘）

给 5 个入口做 inline hook（`0x5FE11F0 / 0x5FE0D70 / 0x5FDCDE0 / 0xF5A960 / 0xE340E0`）+ 一个
replay 线程（`%USERPROFILE%\_wxreplay` 出现时用捕获参数再调一次原函数），实测：

### 成功部分：粘贴链路的入口参数拿到了

```
HIT fF5A960           （UI 事件层，之后紧接着）
HIT entry5FE11F0  a=0000003FF45FEF38  b=00000181F4951910  c=00007FFBD430C3E4  d=00007FFBD9CAECF0
    bt: #1 0x1CB4DE  #2 0xF5A98E  #3 0xF5ADAD  #4 0x63C4A3  #5 0x580407C …
HIT f5FE0D70      a=heap  b=heap  c/d 像打包值
    bt: #1 0x5FE1232  #2 0x1CB4DE  #3 0xF5A98E  #4 0xF5ADAD  #5 0x63C4A3 …
```

* `0x5FE11F0(rcx)=0x3FF45FEF38` 是**栈指针**（调用方临时对象），`rdx=0x181F4951910` 是堆对象，
  `r8/r9` 是**代码/数据指针**（`base+0x63C3E4`、`base+0x9CAECF0`）
* 调用链已完整：`WndProc(0x63C4A3) → 0xF5AD50 → 0xF5A960 → 0x1CB4A0 → 0x5FE11F0 → 0x5FE0D70 → 0x5FDCDE0 → 0x5FDD3F0`

### 失败部分（重要教训）

1. **replay 线程没有执行**：flag 文件被创建但探针日志无 `REPLAY`（怀疑 `%USERPROFILE%`
   在被注入进程里的解析/线程环境问题，未能定位到根因）
2. 在「入口 hook 驻留」的几分钟里，**微信进程自行退出**（`procs=0`）——
   说明对 UI 层函数做入口 hook + 参数转发（尤其第 5 个及以后参数在栈上时）**有崩溃风险**
3. 结论：**这类「UI 入口 hook + 重放」不能作为长期方案**；只能作为一次性取证手段

### 下一步（更稳的做法）

* 不再 hook UI 入口；改为**静态调用**：用 `0x618130(rcx=out_obj)` 构造内容对象（单参数、最安全），
  再按 `0x6181B0` 的语义填路径，最后走 `SendRva`
* 或者接受现状：图片发送保持「剪贴板 + 一次 Ctrl+V」的 UI 兜底（当前生产就是这个），
  等有更多预算再攻全原生

---

## 6.9 多参数入口 hook 的正确做法 + 「0x6181B0 不在这些流程里」的负结果（R158）

### 6.9.1 技术：机器码 stub 保存全部参数（可复用）

R156 的教训是「C++ 只转发 4 个寄存器参数 → 丢栈参数 → 崩」。
正确做法是运行时生成机器码 stub（`plugin-examples/wxtrace9.cpp`）：

```
sub rsp,0x68
mov [rsp+0x00],rcx / [rsp+0x08],rdx / [rsp+0x10],r8 / [rsp+0x18],r9
mov [rsp+0x20],rax / [rsp+0x28],r10 / [rsp+0x30],r11
lea rcx,[rsp]          ; regs 指针
lea rdx,[rsp+0x68]     ; 原 rsp → 返回地址；栈参数在 [rdx+0x28]…
call logger            ; 16 字节对齐满足
add rsp,0x68
<复制来的原 prologue 字节>
mov rax, entry_copyLen
jmp rax
```

* 只需 copyLen 为**指令边界**（0x6181B0 = 13 字节：`55 41 56 56 57 53 48 81 EC 80 01 00 00`）
* logger 里读 `regs[0..6]`（rcx/rdx/r8/r9/rax/r10/r11）与 `stk[5..7]`（第 5~7 个参数）
* 返回地址 = `stk[0]` → 直接得到**调用者模块+RVA**（不需要栈回溯）

### 6.9.2 负结果：0x6181B0 在这些流程里并不被调用

在**全新重启的微信**上装好 stub hook，依次做了：

* 打开有图片历史的会话（`wxid_example_friend`，含一张图片消息）
* 切到另外两个会话
* 剪贴板 `CF_DIB` + `Ctrl+V` 贴图

**结果：0 次命中**（对照实验：旧探针 wxtrace5 同样 0 命中 → 不是 stub 的 bug）。
另外确认：

* `0x618580`（"确保/创建附件目录"）才是**后台频繁调用**的那个（R155 实测：注入后无需操作就有命中）
* `0x6181B0` 只在特定构造路径上出现（R153 曾在搜索/会话切换流程命中过空 wstring 变体）

⇒ 结论：
1. **0x6181B0 不是「粘贴/打开会话」的入口**，之前对它的期待过高
2. 想抓「按路径挂图」的真实入口，应该 hook `0x618580` 的**调用者**（`#1 0x618465` →
   `0x6181B0`；`#2 0x61817B` → `0x618130`；`#3~#6` → `0x23D3xxx` 一族），
   在这几个点上做**一次性的参数捕获**，而不是期待 0x6181B0 被业务路径调用
3. 动态 hook 的边际收益在下降；更稳的路线是**静态阅读 `0x23D3xxx` 一族**的代码（0x400~0x750 大小，
   比 0x1106 的 `0x5FDD3F0` 好读），找出「输入路径 → 内容对象」的构造参数

---

## 6.10 静态阅读 `0x23D3xxx` 一族（R159）

对调用 `0x618130` 的 6 个「内容构造器」做了静态粗读（每个前 ~60 条指令），结论：

| 函数 | 大小 | 入口特征 | 判断 |
|---|---|---|---|
| `0x23D3150` | 0x17F | `cmp [rcx+0x50],0; je` → `mov esi,r8d; mov rdi,rcx` | 虚方法，检查对象状态后构造内容 |
| `0x23D3390` | 0x19B | `cmp [rcx+0x50],0` + `cmp byte [rcx+0x60],1` | 同上（带类型/模式字节判断）|
| `0x23D35F0` | 0x378 | `movzx r9d,[rcx+0x60]; or r9d,2` | 类型号 = 对象状态 OR 2 |
| `0x23D3AB0` | 0x2C6 | 同上（`or r9d,2`）| 同上 |
| `0x23D3E70` | 0x2BB | 同上 | 同上 |
| `0x23D4220` | 0x2F3 | 同上 + 引用 `0x953A070`（疑似字符串表）| 同上 |

共同模式：

```
(rcx = 对象/上下文)
if ([rcx+0x50] == 0) return ...            ; 未初始化状态直接返回
r9d = [rcx+0x60] | 2                        ; 类型/模式
... 组织参数 ...
call 0x618130                               ; 构造内容对象（单参数 out）
```

⇒ 它们是**同一虚接口的不同实现**（按消息类型/内容类型分工），
`0x618130` 是共用的「构造空内容对象」包装器。
「按路径挂图」的入口不在这一族里（这一族拿不到 wstring 路径），
更可能在**更上层的业务函数**（`0x5FDD3F0`、或持有输入框上下文的类）。

### 从这里继续的正确方向

1. 找到「谁调用 `0x23D3xxx`」——因为它们是虚方法，用 `.rdata` vtable 定位类，
   再找 vtable 的派发点（`call [vtable+off]`），就能定位「消息显示/发送」的调度层
2. 或换个角度：从**输入框模型**入手 —— `0x5FE11F0` 的 `rcx`（栈上临时对象）和
   `r14` 的堆对象，追踪这两个对象的来源与用途
3. 现实建议：**原生发图继续投入的性价比已经不高**；文本/收消息/自动回复已全原生，
   图片发送保留「剪贴板 + 一次 Ctrl+V」的 UI 兜底是可接受的工程折中

---

## 6.11 静态线的执行结果（R160，详见 docs/12）

「§6.10 的下一步：找 vtable 派发点」已经执行完，结论如下（全部静态、零注入）：

1. **RTTI 可用**：MSVC x64 的 `vtable-8` 存的是 COL 的绝对 VA，COL 的 `pSelf` 自洽性
   是识别 vtable 的硬判据。全文件扫出 **36,655 个 vtable**；但**微信自家类的类名被加密**
   （TypeDescriptor 里是随机字节），只有 1,042 个第三方库（Skia/ICU/std）类名可读。
2. **消息内容类家族已恢复**：以图片 vtable `0x93AFC08` 为种子、按共享基类槽
   (`0x775B80 / 0x775B90 / 0x16A30`) 聚类，得到 **30 个消息内容类**；
   其中图片是**三兄弟**：`0x93AFC08 / 0x93AFD48 / 0x93AFE88`。
   图片三兄弟的 slot[4..6] 是 clone/账号路径类方法，**没有「按本地路径构造图片消息」的入口**。
3. **修正两处历史结论**：
   * `SessionManager::Service` 的 vtable 起点是 `0x95F4FD8`（`0x95F4FD0` 存的是 COL 指针
     `0x95F56C0` 的 VA），发送路径 `0x2A72440` 是 **slot[1]**，不是 slot[2]；
   * `0x23D3xxx` 那 6 个函数**不是虚方法**（8 字节 VA 槽 0 命中；u32 RVA 命中全在
     `.pdata` 里），是直接调用的普通函数。§6.10 表格里「虚方法」的判断作废，
     但「按路径挂图入口不在这族里」的结论仍然成立。
4. 交付两个可复用工具：`tools/rtti_vtable_scan.py`、`tools/vtable_family.py`
   （换版本重跑即可复现全部数字）。

⇒ 这条线**没能直接给出原生发图入口**，但给出了两个可持续使用的能力：
**运行期按 vtable 指针精确识别对象类型**（比猜字段可靠），以及**消息类型全集清单**
（30 个内容类，后续做「收消息类型识别/发送支持度」都能直接用）。

---

## 6.12 R161 结论：原生发图已打通，「挂图入口」问题被绕过

§6.10/§6.11 一直在找「UI 里按路径挂图」的入口；R161 换了个思路并成功：

1. **ImageMsg 字段语义已恢复**（来源：protobuf schema 注册函数 `0x1A0D520`）：
   `+0x768 image_data`（原始图片字节）、`+0x788/+0x78C 宽高`、`+0x758 image_source`、
   `+0x760 biz_type`、`+0x790/+0x7B0/+0x7D0` 三个可空串；基类 `+0x0B0 to_user`、
   `+0x118` 消息类型（3=图片）、`+0x1C8` 内容字节数。
2. **不需要找挂图入口**：把原始图片字节写进 `image_data`，然后走与文本完全相同的
   owner/sender/params/Send 协议即可；**微信发送管线自动**算 md5、生成缩略图、上传 CDN、
   生成 aeskey，再落库/发送。
3. 实机证据：filehelper 落库 `local_id=60/61` 两条图片消息，XML 里的 md5 与本地文件
   md5 逐一吻合；`cdnbigimgurl`/`cdnthumburl`/`aeskey` 全部由微信自动填好。
4. 限制：图片字节需 <4096（MSVC `_Big_allocation` 未实现）；本版命令只解析 PNG。

⇒ 本文件前 6 节关于「剪贴板/粘贴/附件链路」的坐标仍然有效（用于理解 UI 与 fallback），
但**原生发图不再依赖那条链路**。完整配方见 `docs/13-native-image-send.md`。

---

## 7. 复现命令

```powershell
# 静态：拿 OLE 剪贴板 delay-IAT 槽
python tools/../t_delay.py            # pyfile 解析 delay import（见仓库 tools/README）

# 静态：扫 FF 15 找槽调用点（命中 13 处）
python t_ff15.py

# 运行期：注入探针（数据槽 hook + 调用栈）
copy wxtrace3.dll 到客机 → loader2.exe --dll ...\wxtrace3.dll --pid <Weixin 主进程>
# 然后 Ctrl+V 一次（文本/图片），读 %USERPROFILE%\wxtrace3.log
```

> 本仓库不包含腾讯 DLL；坐标仅对 **4.2.0.53** 有效，换版本必须重新定位。

---

> 合规提醒：本文仅用于学习研究与互操作性分析，禁止用于他人账号自动化、批量营销/骚扰或任何违法用途。完整条款见 [`DISCLAIMER.md`](../DISCLAIMER.md) 与 [`docs/18`](18-compliance-and-legal.md)。
