# 09 · 可复现证据清单

> 本文件记录**实测证据**及其复现方式，供审阅者独立核对。
> 环境：VirtualBox 里的 Windows 11 + 正版微信 4.2.0.53（详见 `10-repro-environment.md`）。

---

## 1. 端到端：收消息 + 自动回复（真人会话）

会话 `wxid_example_friend`（对方发来），数据库原始行（`sender_id=3` 是对方，`2` 是机器人自己）：

| local_id | type | sender_id | 内容（截断） | 说明 |
|---|---|---|---|---|
| 645 | 文本 | **3** | `你还在吗` | 对方发来 |
| 646 | 文本 | **2** | `在呢，晚上还测不` | **机器人自动回复（+17s）** |
| 647 | 图片 | **3** | `<img aeskey="39febf3bc53…"` | 对方发来图片 |
| 648 | 文本 | **2** | `这又是哪儿的海？看着像傍晚的海` | **机器人对图片的回复（+23s）** |

复现：

```python
import wechatauto as wa
db = wa.WeChatDB()
for r in db.get_messages("wxid_example_friend", limit=4):
    print(r["local_id"], r["type"], r["sender_id"], r["content"][:50])
```

> 复现要点：`sender_id` 用来区分方向（2=本机器人，3=对方）。

---

## 2. 原生发送（进程内 `SendRva`）的证据

后端 `/api/get_state` 返回的原生发送计数器（一次真实发送后）：

```json
{"requests": 4, "send_ok": 1, "send_uncertain": 0, "send_failed": 0,
 "fallback": 0, "transport_errors": 0, "fail_streak": 0,
 "enabled": true, "pipe": "\\\\.\\pipe\\wxsend", "available": true, "detail": "pong",
 "last_result": {"ok": true, "stage": "send", "sent": true, "send_called": true,
                 "send_ret": "0x1", "checks": "18/18", "elapsed_ms": 16,
                 "delivered": true, "uncertain": false}}
```

关键判据：

* `pipe` 指向注入进程里的 `wxsend` 命名管道 → 证明是**进程内调用**
* `checks: 18/18` → 运行时 profile 自检（函数地址、vtable、发送器表等）全过
* `fallback: 0`、`transport_errors: 0` → 没有退回 UI/脚本通道
* `send_ret = 0x1`：微信内部返回值，**非 0 不代表失败**；以数据库落库为最终判据

数据库对应行（同一时刻）：

```
filehelper: local_id=56/57/58  type=文本  sender_id=2
```

复现（通过后端生产路径发送）：

```python
# 客机内
import json, os, urllib.request
rt = json.load(open(os.path.expandvars(r"%LOCALAPPDATA%\WeChatPilot\runtime.json")))
req = urllib.request.Request("http://127.0.0.1:%d/api/quick_send" % rt["port"],
    data=json.dumps({"args": ["filehelper", "端到端自检"]}).encode(), method="POST")
req.add_header("X-Token", rt["token"]); req.add_header("Content-Type", "application/json")
print(urllib.request.urlopen(req, timeout=60).read().decode())
# → {"ok": true, "native": true, "send_ret": "0x1", "elapsed_ms": 16}
```

---

## 3. 播放/粘贴图片链路的运行期证据（RE 部分）

### 3.1 OLE 剪贴板（静态）

`Weixin.dll` 的 delay-import 表（`tools/delay_imports.py` 输出）：

```
dll=ole32.dll pIAT=0xBB69F90 pINT=0x9F82A40
  OleGetClipboard       slot_rva=0xBB6A000
  OleSetClipboard       slot_rva=0xBB6A018
  OleFlushClipboard     slot_rva=0xBB69FF8
```

`tools/scan_ff15.py`：扫 `.text` 里所有 `FF 15`（`call qword ptr [rip+disp]`），
命中 13 处且**全部集中在 0x25E2xxx–0x25E3xxx** → Qt 的 Windows 剪贴板实现层。

### 3.2 粘贴链路的调用栈（运行期）

用 `plugin-examples/wxtrace3.cpp`（delay-IAT 数据槽 hook + `RtlCaptureStackBackTrace`）：

```
OleGetClipboard stack[24]:
  #1 Weixin.dll+0x25E2559   ← Qt 剪贴板包装
  #2 Weixin.dll+0x4CD71D9   ← Qt 内部
  #3 Weixin.dll+0x4CD57E4
  #4 Weixin.dll+0x3F107CA / 0x1354608 …    ← 图片/文本分支
```

### 3.3 图片落盘（运行期，IAT hook `CreateFileW`）

```
Weixin.dll+0xBDA429  \\?\...\temp\InputTemp\<uuid>.png
Weixin.dll+0x541802  ...\temp\InputTemp\<uuid>.png
Weixin.dll+0x5422BA  ...\temp\InputTemp\<uuid>.png
```

### 3.4 文件对话框选图 vs 粘贴：同一组读图函数

```
（文件对话框）CreateFileW Weixin.dll+0x541802 path=C:/Users/wechat/_test_img4.png
（剪贴板粘贴）CreateFileW Weixin.dll+0x541802 path=...\temp\InputTemp\<uuid>.png
```

### 3.5 粘贴链路完整坐标（wxtrace6/7 实测）

```
0xBDA380(rcx=obj, edx=0x2A)                  ← 位图落盘
0x541730(wstring=InputTemp\<uuid>.png)       ← 按路径打开
   bt: 0x5FDD6E8 → 0x5FDCF49 → 0x5FE0D96 → 0x5FE1232 → 0x1CB4DE → 0xF5A98E …
0x542200(同一路径)                            ← 读回
   bt: 0x5346F2 → 0xE3412E → 0x5FDD944 → 0x5FDCF49 → …
```

对应函数边界（`tools/wxre.py findfunc`）：

| RVA | 函数 | 大小 |
|---|---|---|
| 0x5FDCF49 | 0x5FDCDE0 | 0x4BD |
| 0x5FDD6E8 / 0x5FDD944 | **0x5FDD3F0** | **0x1106** |
| 0x5FE0D96 | 0x5FE0D70 | 0x2F |
| 0x5FE1232 | **0x5FE11F0** | **0x7D** |
| 0x1CB4DE | 0x1CB4A0 | 0x46 |
| 0xF5A98E / 0xF5ADAD | 0xF5A960 / 0xF5AD50 | 0xF2 / 0x87 |
| 0xE3412E | 0xE340E0 | 0xE9 |
| 0x5346F2 | 0x534590 | 0x571 |

### 3.6 附件内容对象的调用链（wxtrace6 实测，加载历史图片时触发）

```
0x618580(rcx = wstring 附件目录)
  w(a)=...\xwechat_files\<wxid>_<hash>\msg\attach\<md5hex>\<yyyy-mm>\Img
  bt: #1 0x618465 (+0x6181B0 内)  #2 0x61817B (包装器 0x618130)
      #3 0x23D3B32/0x23D31C2/0x23D3683/0x23D3878
      #4 0x23D3CF6/0x23D2EE2  #5 0x23D21CF  #6 0x23C1512
```

---

## 4. 已知的**失败**证据（避免后人踩坑）

| 实验 | 结果 |
|---|---|
| 收消息热路径入口 hook（槽 A `0x1789480`）| 3 次崩溃（13:23 / 14:25 / 14:38，handler 未触发也崩）|
| 注入 `wxtrace`（IAT 探针）+ 触发 | 一次 VirtualBox **guru meditation**（VM 挂起，需 poweroff/startvm）|
| wxtrace7 入口 hook 驻留数分钟 | 微信进程自行退出（UI 层入口 hook + 栈参数不转发有风险）|
| 剪贴板「重放调用」实验 | flag 文件已创建，但 replay 线程未执行，根因未定位 |

结论：**hot path / UI 入口 hook 只能一次性取证，不能常驻**。

---

## 5. 环境健康自检（一键）

```powershell
# 宿主：两个常驻服务
curl http://127.0.0.1:8767/health      # imgd_service（会话1 daemon 桥）
curl http://127.0.0.1:8770/health      # image_bridge（图片发送桥）
```

客机内（后端状态）：

```powershell
python -c "import json,os,urllib.request; rt=json.load(open(os.path.expandvars(r'%LOCALAPPDATA%\WeChatPilot\runtime.json'))); print(rt)"
```

期望：`connected=True`、`native_send.available=True`、`native_send.detail=pong`、`bot.running=True`。

---

## 6. 静态分析证据（R160，2026-12-01 19:30）

| 项 | 数字 / 坐标 | 复现命令 |
|---|---|---|
| 合法 vtable（`vtable-8` → 自洽 COL）| **36,655** 个 | `python tools/vtable_family.py <dll> --stats` |
| 类名明文可读 / 被加密 | 1,042 / 35,613 | 同上 |
| 消息内容类家族（共享 slot[1..3] = `0x775B80/0x775B90/0x16A30`）| **30** 个 | `python tools/vtable_family.py <dll> --seed 0x93AFC08 --slots 1,2,3` |
| 图片内容类三兄弟 | `0x93AFC08` / `0x93AFD48` / `0x93AFE88` | 同上 |
| `0x23D3xxx` 是否为虚方法 | **否**（8 字节 VA 槽 0 命中；u32 RVA 命中全在 `.pdata`）| `python tools/rtti_vtable_scan.py <dll> func 0x23D3150 0x23D3390` |
| 内置工具 API 名（`分类::方法`）| 35 个，字符串池 `0x9669D50–0x966A3E8` | `python tools/wxre.py <dll> strfind "message::"` |
| 工具 stub（`message::` 7 个）| `0x2E5A3D0`…`0x2E5AF60`，各 ~0x180 B | `python tools/wxre.py <dll> strxref 0x966A328` |
| 工具批量注册函数 | `0x2E57430`（size `0x2DF`；唯一绝对指针引用在 `.rdata:0x92168C0`）| `python tools/findref.py calls 0x2E57430` |
| JSON 序列化 / 入参解析 | `0x2E745A0`（message_type/subtype/sender_id/raw_xml）、`0x2E77350`（chat_info）| `python tools/wxre.py <dll> strxref 0x966A290` |

> 以上全部是**静态阅读**，本阶段没有注入任何探针、没有改动微信进程。

细节与负结果见 `docs/11-internal-api-tool-layer.md` 与
`docs/12-vtable-rtti-and-content-class-family.md`。

---

## 7. 原生发图片实机证据（R161，2026-12-01 20:30~20:40）

**发送方式**：注入 DLL 的命名管道命令
`{"cmd":"send_image","target":"filehelper","path":"C:\\Users\\wechat\\test_tiny.png"}`

| local_id | kind | md5（XML） | 本地文件 md5 | length | cdnbigimgurl | aeskey | 结论 |
|---|---|---|---|---|---|---|---|
| 60 | image | `be036aec5f45b4c67422cca361dda991` | `be036aec…` ✅ | 99 | `305f0201…` ✅ | `0b1bfc99…` | 32×32 PNG 原生发送成功 |
| 61 | image | `4c02b5c6e652be1af5a7bcd7408cb30e` | `4c02b5c6…` ✅ | 79 | `305f0201…` ✅ | `45a5ba25…` | 16×16 PNG 第二次成功 |
| 62 | text | — | — | — | — | — | 文本回归（`send_ret=0x1`）|

关键佐证：

* `local_id=60` 的 raw XML 含 `<img hdlength="99" length="99" cdnbigimgurl="…"
  cdnmidimgurl="…" cdnthumburl="…" aeskey="0b1bfc99…" cdnthumblength="765"
  cdnthumbwidth="32" cdnthumbheight="32" md5="be036aec…"/>`
  ⇒ **上传 CDN、缩略图、aeskey 全部由微信发送管线自动完成**（我们只提供原始图片字节）。
* `build_only` 探针先于真发通过：`message_vtable = base+0x93AFC08`、`image_type=3`、
  `teardown_ok=true`、`checks=18/18`；真发后微信进程列表不变（零崩溃）。
* 旧版 DLL 备份在客机 `C:\Users\wechat\wxsend\wxsend_service.backup_pre_image.dll`（可回滚）。

配方与字段表见 **`docs/13-native-image-send.md`**。

---

## 8. R162 大图 / JPG / 后端原生发图（2026-12-01 21:00~21:05）

插件换新 DLL（453,120 B，SHA256 `34EE9084…`，实现了 MSVC `_Big_allocation` + JPEG SOF 解析）
后，直连管道与经后端 API 两条路径各测一遍，DB 与本地 md5 对照：

| local_id | 文件 | 大小(B) | kind | DB md5 | 本地 md5 | 通道 |
|---|---|---|---|---|---|---|
| 65 | test_big_grad.png 320×240 | 127,637 | image | `466c6cf3…` | `466c6cf3…` ✅ | 直连管道 |
| 66 | test_big_grad.png（第二次）| 127,637 | image | `466c6cf3…` | 同 ✅ | 直连管道 |
| 67 | test_photo.jpg 800×600 | 19,898 | image | `e7cdefa9…` | `e7cdefa9…` ✅ | 直连管道 |
| 68 | test_big2.jpg 320×240 | 41,542 | image | `4a139c22…` | `4a139c22…` ✅ | 直连管道 |
| 69 | test_photo.jpg（API 触发）| 19,898 | image | `e7cdefa9…` | 同 ✅ | **后端 API → 原生** |

构造快照（127KB 大图）：`image_data_size=127637`、`image_data_cap=127647`
（= `_Big_allocation` 的 `count-1`）、`message_vtable=base+0x93AFC08`、`teardown_ok=true`、
`send_ret=0x1`；微信进程 pid 列表全程不变（零崩溃）。

后端统计（API 发图后）：`image_requests=1 / image_sent=1 / image_failed=0 / image_fallback=0`，
响应 `transport:"native"`；后端上限 `image_max_bytes=8388608`（8 MiB）。

> 结论：**任意大小 PNG/JPG 的原生发图链路已完整打通，且已接入后端产品链路。**

---

## 9. 2026-12-01 22:12（R163）：实时收消息 S1 安全闸门（实机通过）+ S2 越界崩溃（负结果）

### 9.1 S1：P0 `0x2ED28C0` 入口 detour 安全通过

目标：验证「收消息同步入口」能否安全地挂一个**只计数、零解引用**的探针（为低延迟收消息做前提）。

| 步骤 | 结果 |
|---|---|
| 0) 零 patch `validate` | `CHK1 base=0x7ffbd3cd0000`、`CHK2 SizeOfImage=0xc32a000`、`[B/0x2ED28C0] CHK OK target=0x7ffbd6ba28c0 protect=0x20 指纹匹配` |
| 1) 注入 S1（handler=empty，只记账不碰内存） | `[B/0x2ED28C0] INSTALL OK：跳板 @ 00007FFBCD9C0000，196 字节` |
| 2) 运行 | **9 分 56 秒、16 次事件、0 丢失、0 崩溃**（微信 5 进程 pid 全程不变） |
| 3) 真实入站消息触发 | 探针 `FLUSH @ 21:42:50.390` ↔ 数据库新行 `local_id=666 @ 21:42:51`（**<1s**，且不在周期 sync 节拍上） |
| 4) 自动卸钩 | `FLUSHER 已处理满 16 条，自动卸钩` + `槽 B/0x2ED28C0 卸钩成功（入口已还原）` |
| 5) 入口还原复验 | 卸钩后注入独立新实例（零 patch）：`[B/0x2ED28C0] CHK OK … 指纹匹配` ⇒ **RESTORE OK** |
| 6) 管道协议 | 生产客户端 `native_recv.py` 直接 `ping`/`stats`/`poll` 成功（`\\.\pipe\wxrecv`） |

证据：`_revive/re/logs/wxsync_probe_s1_full.log`、`wxsync_verify2.log`；
实现编排 `_revive/t_sync_probe.py`（validate/s1/watch/verify2/stop）。

> 边界（诚实）：只做了**一次性 10 分钟**探针，**没有**证明可常驻；常驻前必须做数小时稳定性验证。
> 该点适合作为「hint 触发 + 后端读 DB」的生产候选，**不在 hook 里取内容**。

### 9.2 S2-on-P0：在 hook 里跟随两层指针链取字符串 → 微信崩溃（负结果）

按静态布局（记录 stride 0x70、from/to/content 两层指针链）在同一 P0 入口实现
`handler=p0rec`：先整段 `memcpy` 0x70 记录（安全），再跟随指针取字符串。

* 第 1 次事件（空 vector）：安全；
* 第 2 次事件（真实记录）后：**微信崩溃**（微信自带错误报告框，错误号 `3FE2E416F3C1DF50A010BB8425C7835898029483F`；
  无 Windows WER 事件/无新 dump ⇒ 被微信自己的异常处理器接住），
  重启后进入 **Safe Mode** 向导，重新登录（会话已保存，无需扫码）。
* 结论：**静态字段布局 ≠ 运行期安全**。多级堆指针在微信的 sync 工作线程里可能指向已释放/异形对象。
  下一步应改为 **blob-only**（只 memcpy 记录 + 解析固定偏移标量，不跟指针），
  生产路径坚持「hint 触发 + 后端读 DB」，不在 hook 内取字符串。

> 该崩溃与恢复过程记录在私有侧 `re/zz_N_s2p0-crash-R163.md`；恢复步骤：关微信错误报告 →
> Safe Mode 向导 Next×3 → Go to Weixin → Enter Weixin → 重注入 wxsend DLL → 重启后端。


---

> 合规提醒：本文仅用于学习研究与互操作性分析，禁止用于他人账号自动化、批量营销/骚扰或任何违法用途。完整条款见 [`DISCLAIMER.md`](../DISCLAIMER.md) 与 [`docs/18`](18-compliance-and-legal.md)。
