# 14 · 微信 4.2 里「自动通过好友申请」的可行做法（R162 实测）

> 目标版本：微信 **4.2.0.53**（英文 UI）。本文记录 2026-12-01 夜里的一次真实端到端验证：
> 用户删除 bot 好友后重发申请 → 程序自动/半自动通过 → 好友关系恢复、消息可送达。
> 结论同样适用于「主动加好友」的 UI 路径（同一条 Contacts → New Friends 链路）。
>
> ⚠️ **合规提醒**：本文仅记录**自有账号**在测试环境中的 UI 自动化方法。**严禁**用于
> 他人账号、批量加好友、营销引流、骚扰或任何违反微信用户协议/法律的行为；使用风险自负，
> 详见仓库根目录 [`DISCLAIMER.md`](../DISCLAIMER.md)。

---

## 1. 先说最重要的坑：微信 4.2 的 UIA 树是**空**的

`uiautomation`（UIA）枚举微信主窗口时只得到：

```
WindowControl "Weixin" (Qt51514QWindowIcon)
  └─ PaneControl "Weixin" (Qt51514QWindowIcon)     ← 没有 children
```

对主窗口 `GetChildren()` 只有 1 个 Pane；在 Pane 下再取 `GetChildren()` 得到 0 个控件。
所以任何「按 Name/AutomationId 找 通讯录 / 新的朋友 / 通过 按钮」的脚本（老的
`friend_auto_accept.py`、以及 `wechatauto` 库的 UIA 路径）**在本版本都会永远
`Find Control Timeout`**。这不是名字写错（英文 `Contacts`/`New Friends` 也对不上），
而是 Qt 窗口根本没向 UIA 暴露内部控件。

⇒ **只能走「截图 + 坐标点击」**。

---

## 2. 窗口几何（截图坐标 ↔ 客户区坐标）

实测（屏幕 1280×900、DPI 96）：

```
Weixin window_rect      = [194, 113, 1090, 761]     // GetWindowRect
Weixin client_rect      = [0, 0, 880, 640]          // GetClientRect
client_origin_screen    = (202, 113)                // ClientToScreen(0,0)
截图（wxauto.screenshot） = 整屏 1280×900，截图像素 = 屏幕绝对坐标
```

换算：**客户区坐标 = 截图坐标 − (202, 113)**。

daemon 两个点击接口的语义（`_revive/imgd.py`）：

| 命令 | 坐标语义 | 说明 |
|---|---|---|
| `click_client(hwnd, x, y)` | 客户区坐标 | `PostMessage(hwnd, WM_LBUTTON*, lParam=x|y<<16)` |
| `click(x, y, hwnd=…)` | 屏幕绝对坐标 | 内部按该 hwnd 的 `GetWindowRect` 转客户区 |

⚠️ 两者**不能混用**：把截图坐标当客户区坐标发，会整体偏移 (202,113) 而点空。

---

## 3. 通过好友申请的完整坐标路径（客户区）

| 步骤 | 动作 | 客户区坐标 | 成功判据 |
|---|---|---|---|
| 0 | 确保主窗在前台 | — | `wxauto.wechat_main()['fg']==1` |
| 1 | 点 **Contacts** 页签（左栏第 2 个图标） | `(30, 155)` | 左栏出现 `Manage Contacts` |
| 2 | 展开 **New Friends**（节点头） | `(128, 149)` | 出现申请列表（有红点则更好认） |
| 3 | 选中第一条申请 | `(188, 203)` | 右侧出现申请人资料卡 + `Verify Now` 按钮 |
| 4 | 点 **Verify Now** | `(585, 360)` | 弹出 **`Confirm Friend Request`** 窗口 |
| 5 | 点弹窗 **OK** | 见下节（**必须对弹窗自己的 hwnd**） | 屏幕出现 `✓ Verified` |
| 6 | 回 WeChat 页签 | `(30, 106)` | 聊天列表出现「你已添加了XXX，现在可以…」；新消息不再带红色感叹号 |

---

## 4. 决定性细节：`Confirm Friend Request` 是**独立顶层窗口**

`Verify Now` 弹出的确认框不是主窗口内的子控件，而是独立的顶层窗口：

```
daemon winlist ->
  {"h": 918164,  "title": "Weixin",                 "rect": [194,113,1090,761]}
  {"h": 2753086, "title": "Confirm Friend Request", "rect": [451,105,827,753]}   ← 这个
```

正确点法：

```python
# 1) 从 winlist 里按标题找弹窗 hwnd
dlg = next(w for w in wxauto.daemon("winlist")["windows"]
           if "Confirm Friend Request" in (w.get("title") or ""))["h"]
# 2) 对该 hwnd 发绝对屏幕坐标点击（内部会转客户区）
wxauto.daemon("click", hwnd=dlg, x=570, y=709)   # OK 按钮（屏幕坐标）
# 3) 成功判据：屏幕出现 "Verified" toast
```

**踩过的坑**：把点击发给主窗口 `hwnd=Weixin` —— 只会把弹窗"点没"（等于点外部关闭），
好友申请**不会**被通过；表现为列表一直 `Request sent`、之后发消息全是红色感叹号。
另外：先把主窗 `SetForegroundWindow` 再点弹窗也可能失败，应**直接** `SetForegroundWindow(弹窗)` 后点。

---

## 5. 判定「真的是好友」的四条证据

1. 屏幕出现 **`Verified`** toast；
2. 聊天列表出现系统消息「**你已添加了XXX，现在可以…**」（DB 里是一条 `系统消息` 行）；
3. 给目标发消息**不再出现红色感叹号**（DB 新增文本行，API 返回 `ok/native`）；
4. DB/联系人：目标出现在联系人列表（本次 16→24 人）；`@stranger` 后缀在 4.2 已不能当好友判据。

本次实测（2026-12-01 20:48）：`示例好友 / R162-friend-test` 通过，
`系统消息 local_id=654`，随后测试消息 `local_id=656` 无红叹号。

---

## 6. 幂等自动化脚本（仓库私有侧 `_revive/`）

| 文件 | 作用 |
|---|---|
| `_revive/t_friend_auto.py` | 宿主唯一入口：`--once` 一轮 / `--watch --interval 120` 常驻 / `--status` / `--once --diagnose` |
| `_revive/guest_scripts/friend_auto_guest.py` | 客机会话1内执行（找窗/悬停/点击/截图判据）|
| `_revive/t_friend_upload_srv.py` | 客机→宿主截图回传桥（8799），绕开 VBox screenshotpng 失效 |

实测幂等：无待通过申请时 `--once` 三次均 `{"ok":true,"pending":0,"accepted":0,"action":"none"}`，
**0 次点击、~0.06s**；`--diagnose` 强制走完导航链路验证坐标与展开后安全返回聊天列表。
成功/失败都会 append 到客机 `%LOCALAPPDATA%\WeChatPilot\social_actions.jsonl`：

```json
{"ts": ..., "type": "friend_accept", "target": "示例好友", "result": "ok",
 "evidence": "New Friends 顶部申请 → Confirm Friend Request OK → Verified → 聊天列表出现会话",
 "decision": "验证消息明确", "source": "autofriend"}
```

---

## 7. 原生（进程内）加好友接口：暂不可行

静态检索 `Weixin.dll` 只找到协议层字符串：

```
/cgi-bin/micromsg-bin/verifyuser
micromsg.VerifyUserRequest / VerifyUserResponse / VerifyUserInfo
VerifyFriendWindow / OnConfirmToSendVerifyFriend
```

工具层（docs/11 那套 `contact::*`）只有 `search_contacts` / `search_contacts_by_pinyin` /
`getcontact` 三个**只读**工具，没有「通过申请/加好友」。要走原生需要
Qt meta-object → 槽函数 → 构造 `VerifyUserRequest` → 网络层，链路长且风险高，
**不建议为了加好友去注入 hook**。用本文的坐标 UI 路径即可（确定性高、可恢复）。

---

## 8. 限制

* **无 OCR**：journal 里的 target 名称靠 DB diff 反查；落盘延迟时会写成 `unknown`。
* 坐标是「当前窗口尺寸（客户区 880×640）」测出来的；窗口大小/DPI 变化要按比例换算。
* 若有人已读掉红点但还没通过，脚本会保守跳过（不误点）。
* 好友通过后建议立刻发一条测试消息，用「无红色感叹号 + DB 新行」做最终确认。

---

## 9. R162 深夜修正：把「脚本自动通过」真正跑通（实测）

第一次真机跑「纯脚本自动通过」时连踩 4 个坑，全部修复后**脚本成功自动通过了一条真实申请**
（`示例好友`，DB 系统消息 `local_id=660`，资料卡状态 `Added`，随后互发消息正常）。修正如下：

| # | 坑 / 旧实现 | 现象 | 修正 |
|---|---|---|---|
| 1 | 用「Contacts 页签红点」做快速判据，红点<阈值就直接返回 0 | 红点被打开页面清掉了，但申请还在 → 永远判「无申请」 | 红点只当提示；真正进入 Contacts → 展开 New Friends → 点第一行 → 用详情页有没有 **Verify Now** 做判据 |
| 2 | `verify_btn_present` 按旧版 `#E0E0E0`(224)、区域 y 461..484 检测 | `verify_btn_pixels=0`，明明按钮在 | 实测按钮填充色 **#EDEDED=(237,237,237)**、背景 (250,250,250)；区域改为屏幕 (722,468)-(882,513)，阈值 `233..241` 且 RGB 近相等 |
| 3 | 用**全局鼠标点击**（SetCursorPos+mouse_event）点弹窗 OK | 点了弹窗不关，申请不通过 | 改为向**独立弹窗 hwnd** `PostMessage(WM_LBUTTONDOWN/UP)` 客户区坐标（实测 client≈(119,604)）；全局鼠标点击对 Qt 弹窗无效 |
| 4 | 点完 OK 立刻 `find_dialog()` 判成败 | 弹窗异步关闭（1~2s）、DB 异步刷新（最长 ~10s）→ 成功被误判 `failed` | 轮询等弹窗消失（≤8s），再轮询 DB「新好友」（≤10s）；结果三态：**ok**（DB 见新好友）/ **uncertain**（弹窗消失但 DB 未刷新）/ **failed** |

修正后的成功证据链（2026-12-01 21:12）：

```
Contacts(红点已被清) → 展开 New Friends → 第一行 示例好友
 → 详情页 Verify Now 像素=2966（>1200 判定为待通过）
 → 点 Verify Now → 独立顶层窗 Confirm Friend Request (hwnd=6947526)
 → PostMessage OK @client(119,604) → 弹窗消失
 → DB 系统消息 local_id=660（"你已添加了示例好友…"）
 → 联系人资料卡状态 Added（Weixin ID: linweiyi12l）
 → 互发消息正常（本地 native 发送 16ms，无红色感叹号）
 → journal: {"type":"friend_accept","result":"ok","source":"autofriend", ...}
```

> 说明：更早一条 `result=failed` 是同一次成功动作的**竞态误判**（见坑 4），已在
> `social_actions.jsonl` 追加 `correction:true` 的 ok 记录说明。

当前常驻 watcher：客机会话 1 `pythonw --watch --interval 120`（宿主编排入口
`_revive/t_friend_auto.py --watch`），无申请时只做只读核查、0 误点。
