# 06 · 踩坑清单

> 每条都真实踩过。很多坑会**伪装成「版本不匹配」或「微信不稳定」**，把人带偏很久。

---

## A. 工具/脚本层的坑（会伪装成「版本差异太大」）

### A5（2026-12-01 新增）`findref.py refs` 恒为 0 命中 —— 两个叠加的 bug

现象：`refs <rva>` 永远输出「命中 0 处」，导致一度得出**「微信隐藏了 vtable 地址引用」**
的错误结论（实际上 refs 只要修好就能命中，例如 registry vtable `0x92168B8` 有 2 处引用）。

根因（两处叠加）：

1. `verify_rip_ref` 里 `md.disasm(code, base_rva)` 传的基址是 **RVA**，但换算
   `end_off` 时按 **VA** 写了 `ins.address - IMGBASE - sec["rva"]`，永远对不上；
2. disp32 占 4 字节 `[disp_pos, disp_pos+4)`，指令末字节应是 `disp_pos + 3`，
   旧代码拿 `end_off == disp_pos` 比较，差 3 字节。

修法：按 RVA 语义计算（`ins.address - sec["rva"]`），并把比较改成 `end_off == disp_pos + 3`；
目标比较也用 RVA（`ins.address + ins.size + op.mem.disp == target`）。
修复后 `refs 0x966A328` 命中 8 处、`refs 0x92168B8` 命中 2 处，与交叉验证一致。

> 教训与第 4 条（工具 bug 会伪装成版本差异）同源：**工具的 0 命中要先自证**。
> 公共仓库 `tools/findref.py` 已包含修复。


### A1. 字节模式搜索漏位置（最隐蔽）

```python
# ❌ 错误：reshape 后 stride 搜索只覆盖 1/L 的位置
hits = (arr.reshape(-1, L) == pattern).all(axis=1)
```

后果：4 字节模式漏 3/4，13 字节序言漏 9/13 → 所有「精确匹配」永远 0 命中。
一度让我们以为「4.2.0.53 和 4.2.0.12 差太多、profile 不能用」。

✅ 正确：逐位置扫描（或用 `find_all_bytes`），并对已知答案自检。

### A2. 缓存 key 不含 DLL 身份

`.pdata`/字符串缓存只比 mtime、不区分 DLL 文件 → 分析第二个 DLL 时套用第一个的函数表
（函数数 493,025 而非 515,063）。✅ key 必须含**大小 + mtime + 文件名**。

### A3. `pe()` 做成全局单例

同时分析两个 DLL 时，「新版」的节表其实是旧版的（读出 `size=0xAA4CE1E0` 这种荒唐值）。

### A4. 用 `.pdata` 判断「是不是代码」

微信有大量叶子函数/thunk **没有 `.pdata` 记录**（`xor eax,eax; ret`、`lea rax,[rcx+8]; ret` 这类）。
用 `.pdata` 判断会得出「没有任何 vtable 含 Send」的错误结论。
✅ 改用「字节形态」判断：可读 + 前几条指令能连续解码 + 不以明显数据开头。

---

## B. 静态分析的坑

### B1. 位移索引是「类无关」的

`[reg+0x180]` 只说明偏移。多个类字段偏移重合是常态。
只用位移索引 → 268 个候选、混入无关类；与调用图求交 → 15 个（全部落在消息实现区）。

### B2. byte-pattern 找不到 disp8

≤0x7F 的位移只占 1 字节（`[rsi+0x28]` = `4c 8b 4e 28`），4 字节模式 `28 00 00 00` 永远找不到。
✅ 必须逐指令反汇编（`memindex.py` 就是这么做的）。

### B3. RVA ↔ 文件偏移方向搞反

把 `.rdata` 写成 `rva + 0xC00` → 读出高熵数据，还以为是 vtable。
✅ 用 pefile 节表换算；每次用**已知锚点字节**自检。

### B4. VA / RVA 混淆

查「某指令属于哪个函数」时传绝对 VA → 所有命中都归到「函数 0x0」。这个错犯过两次。

### B5. 字符串/vtable 的静态引用在 4.x 里被隐藏

对已知字符串 RVA、已知 vtable RVA 做 `lea`/`p64`/`p32`/`movabs` 扫描，**全部 0 命中**。
✅ 别死磕 xref；改调用图 + 位移签名求交 + 运行期观察。

---

## C. 运行期/hook 的坑

### C1. 收消息热路径入口 hook 会崩（3 次实测）

`0x1789480`（槽 A）挂入口 hook，**即使 handler 没触发也会崩**（13:23 / 14:25 / 14:38）。
✅ 不要在热路径无人值守挂入口 hook；必须用时改成「一次性 + 抓满自动卸钩」。
✅ 备选：hook 单一 call 点（`0x1789559` / `0x38B819C`），爆炸半径更小。

### C2. hook 里做阻塞 IO

`direct` 模式 handler 里写文件（11ms/次）→ 疑似崩溃诱因。
✅ hook 里只 `memcpy` 进环形缓冲；落盘交给独立线程（WeChatFerry 的 `get_msg` 轮询模型同理）。

### C3. 进程内裸内存扫描

不 `VirtualQuery` 逐页 + 不 SEH 的大循环 → 读到别人刚释放的页 → 崩微信（两次）。
✅ 逐页 `VirtualQuery` + `__try/__except`。

### C4. 注入后不验证副作用

探针 DLL 注入后**先什么都不触发**，观察几分钟；再触发业务操作。
我们有次触发后 VirtualBox 直接 guru meditation，只能 `poweroff` 重启。

### C5. 判据用「返回码」而不是「结果」

微信的发送内部调用返回值 `!= 0` **不代表失败**。
✅ 三态：成功 / `uncertain`（写成功读不到，**不重发**）/ `fallback_safe`（可回落）。

---

## D. 微信 4.x UI 自动化的坑（只能当 fallback）

> 前置事实：微信 4.x 是 **Qt** 界面 —— UIA 树为空、VirtualBox 无鼠标注入、
> 客机内 `SendInput / SetCursorPos / mouse_event` 全部无效。
> 唯一有效的点击是**会话 1 进程内 `PostMessage`**。

| 坑 | 现象 | 规避 |
|---|---|---|
| D1 `Ctrl+F` 行为不固定 | 有时开下拉搜索框，有时开整页 `Search Results` | 用像素判据区分「搜索框激活（绿色描边）」与「整页搜索」；后者要先退出 |
| D2 搜索结果**双击** | 会话被弹成独立窗口，主窗口聊天区变空 | 只单击一次；两次点击间隔要远大于双击阈值 |
| D3 关掉 `Chrome_WidgetWin_*` 内部窗口 | 微信 UI 重置、甚至掉登录页 | 不要动微信内部窗口，只关标准的 `#32770` 对话框 |
| D4 主窗口「全白不渲染」 | 截图全白，所有操作失效 | 彻底重启微信，等「左侧会话列表出现内容」再操作（像素就绪检测） |
| D5 关窗口后进托盘 | 主窗口不可见 → 误以为没启动，重复启动出第二个登录页把 UI 抢走 | 先枚举**隐藏窗口**并 `ShowWindow(restore)`；有进程就绝不重复启动 |
| D6 登录页是小窗口（约 296×388） | `Ctrl+F` 全部无效 | 用「窗口宽度 <500 = 登录页」判据，点 `Enter Weixin` |
| D7 数据库落库有延迟 | 图片消息发出后 5~10s 才查到 | 验证要轮询（8s 左右），别发完立刻断言失败 |
| D8 宿主机键盘注入的细节 | `keyboardputstring` 对含 `\ : _` 的串会**整串丢失**；`keyboardputscancode` 只接受裸十六进制（`0xe0` 会报错）；Ctrl/Alt 容易卡住 | 自己维护 scancode 表逐字符打字；每次按键前先发一遍修饰键释放 |

---

## E. 环境/VirtualBox 的坑

| 坑 | 现象 | 规避 |
|---|---|---|
| E1 VM 资源被饿死 | 宿主机跑 4 分钟全量反汇编 → 客机时钟滞后 14s→34s，并报 `TM: Giving up catch-up` | 单次重活 ≤几十秒；跑完测客机时钟；>10s 停手 |
| E2 `kill` 带 `-Wait` 的后台任务 | VBoxHeadless 是它的子进程，会被一起带走 → VM aborted | 别杀带子进程的 job；用 `taskkill` 精确定位 |
| E3 内存 ballooning 反效果 | `guestmemoryballoon` 在 Windows 宿主上让 VBoxHeadless 工作集**变大**、宿主可用内存**变少** | 别用 ballooning；改成客机内清理进程/停索引器/停不必要服务 |
| E4 guru meditation | 客机进程里做了激进操作（如危险 hook）后整个 VM 挂 | `controlvm poweroff` → `startvm --type headless`；重要资料及时落盘 |

---

## G. 微信 4.2 UI 自动化（R162 实测的三个硬坑）

1. **UIA 控件树是空的**：`uiautomation` 枚举微信主窗口只得到
   `WindowControl "Weixin"(Qt51514QWindowIcon)` → 一个
   `PaneControl "Weixin"`，再无 children。所有「按控件名找 通讯录/新的朋友/通过」的脚本
   （包括 `wechatauto` 库的 UIA 路径）在本版本**必然 `Find Control timeout`**。
   不要怀疑名字写错（英文 `Contacts`/`New Friends` 同样找不到）——要换**截图+坐标点击**。
2. **`Confirm Friend Request` 是独立顶层窗口**：`Verify Now` 弹出的确认框不是主窗子控件。
   把点击 `PostMessage` 给主窗 hwnd 只会"点没"弹窗（等于点外部关闭），申请**不会被通过**；
   必须 `winlist` 按标题取到弹窗 hwnd，再 `click(hwnd=弹窗, 屏幕坐标)`，并先对弹窗
   `SetForegroundWindow`（不要先抬主窗）。
3. **点击坐标语义有两种，不能混用**：`click_client` 收**客户区坐标**（`= 截图像素 − (202,113)`，
   本机 1280×900/DPI96 实测）；`click` 收**屏幕绝对坐标**（内部按目标 hwnd 的 rect 转客户区）。
   混用会整体偏移 (202,113) 而点空，且症状很像"弹窗/按钮没反应"。

## F. 一句话原则

> **能进程外解决就不要注入；必须注入只做「读 + 转发」；绝不在热路径做重活；
> 任何「看起来是版本差异」的失败，先怀疑自己的工具。**

---

> 合规提醒：本文仅用于学习研究与互操作性分析，禁止用于他人账号自动化、批量营销/骚扰或任何违法用途。完整条款见 [`DISCLAIMER.md`](../DISCLAIMER.md) 与 [`docs/18`](18-compliance-and-legal.md)。
