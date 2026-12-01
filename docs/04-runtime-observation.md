# 04 · 运行时观察：hook 设计、安全边界、崩溃复盘

> 微信 4.x 把关键引用隐藏后，很多结论只能靠「运行期观察」得到。
> 但注入类工具**本身就可能把微信搞崩**。本文记录我们实际用过的三种观察手段、
> 它们的爆炸半径，以及三次崩溃的复盘结论。
>
> ⚠️ **合规提醒**：本文的注入/hook/内存改写手段**仅限自有账号与自有测试环境**的研究用途；
> 严禁用于他人账号、绕过安全机制或任何违反微信用户协议/法律的行为。风险自负，
> 详见仓库根目录 [`DISCLAIMER.md`](../DISCLAIMER.md)。

---

## 1. 收消息链路（已摸清）与三个可挂点

```
槽 B  0x2ED28C0   sync 包入口
  └─ 0x5739E90
       └─ 0x17E88D0
            └─ 0xA89870   Create/Clone（7 个串 + 分配 0x2E8 + 4 次 memcpy）
                 └─ 744B 消息对象
                      ├─ 槽 C 0x38B7E50  AddMessageListToDBForSync
                      └─ 槽 A 0x1789480  收消息包装层（RDX = vector<744B 对象>*）
```

| 槽 | 挂点 | 调用方数量 | 结论 |
|---|---|---|---|
| A | `0x1789480` | 4 | 曾用来实时抓明文，**入口 hook 会导致崩溃（3 次）** |
| B | `0x2ED28C0` | 少 | 更靠上，payload 还没解出消息对象 |
| C | `0x38B7E50` | 3 | 写库前，**理论爆炸半径更小（备选）** |

> 生产版本最终**没有用 hook 收消息**，而是读微信自己的数据库（见 §4）。

---

## 2. 三种观察手段与爆炸半径

### 2.1 单一 call 点 hook（5 字节 rel32 jmp）——半径最小

适用：目标函数有多个调用方、但只有一条是业务路径。
例：槽 A 只有 4 处调用、槽 C 只有 3 处调用，挑「只走收消息的那一个 call 点」打 jmp，
避免影响初始化等其它调用方。

### 2.2 函数入口 hook（trampoline，手写 x64 跳板）——通用但危险

```asm
; 手写跳板（示例，195 字节空间 + 原指令备份）
push rax / mov rax, target / jmp rax  ... + SafeWriteCode（VirtualProtect 后写）
```

**崩溃复盘（同一天 3 次，均在真实同步路径上）**：

| 时间 | 现象 | 结论 |
|---|---|---|
| 13:23 | 挂槽 A 后收消息即崩 | handler 未触发也崩 ⇒ 不是 handler 逻辑问题 |
| 14:25 | 同上 | 继续简化 handler（只 memcpy）仍崩 |
| 14:38 | 同上 | **热路径入口 hook 本身不可靠**，不是 payload 处理的问题 |

⇒ **纪律：不要在收消息热路径上无人值守挂入口 hook。**
若必须抓数据，用「一次性模式」：抓满 N 条立即自动卸钩，并确保崩溃可恢复。

### 2.3 IAT hook 少量 Win32 API——半径小、用于「定位内部流程」

用于回答「微信读剪贴板/读图片文件的那段代码在哪个 RVA」。
示例：`plugin-examples/wxtrace.cpp`

* 只替换主 exe / `Weixin.dll` 的 IAT 项（不动代码段、不需要 trampoline）
* 每次调用：算「模块+RVA」→ 追加一行日志 → 立刻转发原函数
* 有日志条数上限；hook 里不做阻塞 IO、不做分配
* 目标 API：`CreateFileW`、`GetClipboardData`、`SetClipboardData`

⚠️ 注意：如果微信是**动态解析** API（GetProcAddress），IAT 里就没有这项，hook 会落空
（日志会打 `HOOK ... NOT FOUND`，据此判断）。

> 实测教训：这类探针也要**先在正常微信上验证无害**再触发操作；
> 我们有一次在 VM 里触发后出现 VirtualBox **guru meditation**（VM 直接崩），
> 只能 `poweroff` + 重新 `startvm` 恢复。探针 DLL 一定要先在「不触发业务流程」的状态下注入验证。

---

## 3. 进程内内存扫描（找 vtable 实例）——必须逐页保护

```cpp
for (BYTE* p = (BYTE*)0x10000; p < limit; ) {
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) break;
    if (mbi.State == MEM_COMMIT && !(mbi.Type & MEM_IMAGE) && (mbi.Protect & 可读)) {
        __try { /* 逐 8 字节比较首字段 == vtable */ }
        __except (EXCEPTION_EXECUTE_HANDLER) { /* 跳过被释放的页 */ }
    }
    p = (BYTE*)mbi.BaseAddress + mbi.RegionSize;
}
```

反面教材：裸大循环扫描（不 VirtualQuery + 不 SEH）→ 读到其它线程刚释放的页 → 崩微信（实测两次）。

---

## 4. 退路：不 hook 也能拿到消息（数据库）

生产版本用「读微信自己的数据库」代替 hook：

* 第三方库 `wechatauto`（SQLCipher）解出 4.x 数据库
* 图片消息的 `content` 是 **zstd 压缩的 XML**（`<msg><img aeskey cdnthumburl md5 length …>`），
  `packed_info` 是含 md5 的 protobuf
* 优点：**零注入、零崩溃风险**；缺点：有延迟（自测图片消息落库有 5~10s 延迟）

发送侧仍用原生 DLL（进程内 `SendRva`），接收侧用数据库 —— 这是「稳」与「快」的折中。

---

## 5. 会话 1 自动化（仅作为 fallback，不作为产品路线）

原生接口未覆盖的能力（例如「发图片」）在过渡期用 UI 自动化兜底。
微信 4.x 的 UI 是 **Qt**，且：

* UIA 树为空（`uiautomation` 找不到任何控件）
* VirtualBox 无鼠标注入；客机内 `SendInput / SetCursorPos / mouse_event` 实测**完全无效**
* 唯一有效的点击 = **会话 1 进程内 `PostMessage(hwnd, WM_LBUTTONDOWN/UP, 客户区坐标)`**
* 键盘只能从**宿主机** `VBoxManage controlvm keyboardputscancode`（客机内 `keybd_event` 同样无效）
* 中文输入 = 会话 1 里写剪贴板 + 微信 `Ctrl+F` → `Ctrl+V`

因此写了「会话 1 守护进程」（`imgd`）：Task Scheduler COM（`TASK_LOGON_INTERACTIVE_TOKEN`）
在交互会话启动一次，之后宿主通过**反向 TCP**（客机主动连宿主，绕开 NAT 防火墙）
下发命令：窗口枚举/前台化/剪贴板/PostMessage 点击/进程启动/数据库查询。

实测「剪贴板放 CF_DIB → Ctrl+V → Enter」可以发出图片（数据库可见 `type=图片`），
但**每次 20~40s、且依赖微信 UI 状态**——所以只当兜底，不当产品。

---

## 6. 一条总纪律

> **能在进程外解决的，就不要注入；必须注入的，只做「读 + 转发」，绝不在 hook 里做重活；
> 只在一次性、可恢复的前提下挂热路径。**
