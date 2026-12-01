# 13 · 原生发图片：已打通（2026-12-01 晚，R161）

> 目标版本：微信 **4.2.0.53**，`Weixin.dll` 204,154,920 B，`ImageBase=0x180000000`。
> 本文记录**从进程内构造图片消息对象并调用原生 Send 发出图片**的完整配方与实机证据。
> 与文本发送同构：同一套 owner/sender/params/Send 协议，只换对象 vtable、ctor 与字段。

---

## 1. 结论（已验证）

| 项 | 结果 |
|---|---|
| 构造 `ImageMsg` 并调用原生 `Send` | ✅ 成功，微信进程零崩溃 |
| 数据库落库 | ✅ `filehelper` 连续两条 `type=图片`：`local_id=60`、`61` |
| md5 正确性 | ✅ XML `md5` 与本地文件 md5 **逐一吻合**（`be036aec…` / `4c02b5c6…`）|
| 上传 CDN | ✅ 发送管线**自动完成**：XML 里 `cdnbigimgurl`/`cdnmidimgurl`/`cdnthumburl`/`aeskey`/缩略图字段齐全 |
| 文本路径回归 | ✅ 同一 DLL 文本发送正常（`local_id=62 type=文本`，`send_ret=0x1`）|

⇒ **不需要自己做上传**：只要把「原始图片字节」放进 `ImageMsg.image_data`，微信发送管线会自算 md5、
生成缩略图、上传 CDN、生成 aeskey，再落库/发送。这是本次最重要的发现。

**R162 更新（2026-12-01 深夜）**：MSVC `std::string` 的 `_Big_allocation` 已实现（任意大小）、
PNG/JPG 均可发、后端已切到原生发图（UI 剪贴板桥仅作超限兜底）。详见本文 §8。

---

## 2. 对象模型（与文本完全相同）

```
owner = Allocate(0x800)                  // 引用计数控制块（图片与文本同为 0x800）
  owner + 0x00 = base + 0x93AFB78        // 图片 owner/control vtable（与文本 owner 表槽位完全相同）
  owner + 0x08 = 0x100000001             // strong/weak refs 各 1
  message = owner + 0x10                 // ImageMsg body，0x7F0 字节
    message + 0x00 = base + 0x93AFC08    // 图片 message vtable（ctor 写入，必须校验）
```

`sender`（0x28）+ 向量块（0x20，元素 = `{message, owner}`）+ `params`（0xE8，由 Factory `0xF590` 填）
三条与文本发送完全一致（见 `docs/03-native-send.md`），**直接复用**。

---

## 3. ImageMsg 字段表（来自 protobuf schema 注册函数 `0x1A0D520`）

`0x1A0D520` 把 8 个字段按偏移注册进 pb 描述符，并配 `serialize/deserialize_pb_image_source|biz_type`；
类名可由 vtable 槽[5]（getter `0x1A0E280`）读出：**`ImageMessageSendSource`**。

| message 偏移 | 类型 | pb 字段名 | 语义 / 本版取值 |
|---|---|---|---|
| `+0x758` | i32 | `pb_image_source` | 来源枚举，本版 **0** |
| `+0x760` | i32 | `pb_biz_type` | 业务类型，本版 **0** |
| `+0x768` | std::string | `image_data` | **原始图片字节（二进制安全）** ← 关键 |
| `+0x788` | u32 | `width` | 像素宽 |
| `+0x78C` | u32 | `height` | 像素高 |
| `+0x790` | std::string | `image_source_url` | 可空 |
| `+0x7B0` | std::string | `appid` | 可空 |
| `+0x7D0` | std::string | `app_name` | 可空 |

基类部分（前 0x758 字节，文本/图片共用）：

| 偏移 | 类型 | 语义 |
|---|---|---|
| `+0x0B0` | std::string | `to_user`（目标 wxid / filehelper）|
| `+0x118` | u64 | 消息类型：**1=文本、3=图片、0x2B=视频、0x30=位置** |
| `+0x1C8` | u64 | 内容字节数（图片 = 图片数据字节数）|
| `+0x758` 起 | — | 图片自有区（上表）；文本的正文在 `+0x758`（同为 std::string）|

> MSVC std::string：`buf@+0`、`size@+0x10`、`cap@+0x18`（SSO cap=15；堆串 cap = 分配字节数 − 1）。

---

## 4. 最小配方（可复现）

```text
1) owner = Allocate(0x800); memset 0
   owner[0] = base + 0x93AFB78; owner[8] = 0x100000001
2) message = owner + 0x10; call ImageCtor(0x1A0D3E0)(message)
   校验 *(u64*)message == base + 0x93AFC08，否则拒绝继续
3) 填字段：
   WriteMsString(message + 0x0B0, target)              // 目标 wxid
   *(u64*)(message + 0x118) = 3                        // 图片类型
   *(u64*)(message + 0x1C8) = dataLen                  // 内容字节数
   WriteMsStringBytes(message + 0x768, imageBytes, N)  // 原始图片字节（N<4096）
   *(u32*)(message + 0x788) = width
   *(u32*)(message + 0x78C) = height
4) sender(0x28): sender[0]=base+0x93DFFB8, +0x08/+0x10/+0x18 = vector begin/end/cap,
   +0x20=1；vector(0x20): [0]=message, [8]=owner
5) params(0xE8) ← Factory(0xF590)(params, &f1,&f2,&f3, &zeroed16, 1)   // 同文本
6) call Send(0x196D290)(sender, params)
7) teardown：同文本（sender 虚析构 vtable[4](sender,true)；不要重复释放 owner）
```

`WriteMsString` 的要求：目标字段当前必须是「空 SSO（size=0, cap=15）」；长度 ≤15 写内联缓冲，
否则用 `AllocateRva(0x776931C)` 分配 `(len+16)&~15` 字节、memcpy、cap=分配字节数−1。
**分配字节数 ≥4096 时走 MSVC `_Big_allocation` 语义**（R162 已实现，从微信 ImageMsg 的
拷贝构造/析构两条路径实测逆出）：

```
count  = 分配字节数 = capacity + 1              // count = (len+16) & ~15
count <  4096 : block = Allocate(count);                       buf = block
count >= 4096 : block = Allocate(count + 0x27)                 // 多要 0x27
                P     = (block + 0x27) & ~0x1F                 // 32 字节对齐
                [P - 8] = block                                // 回存原始指针
                buf = P, cap = count - 1                       // 释放侧会读 [P-8] 再 delete(block)
```

---

## 5. 实机证据（2026-12-01 20:30~20:40）

发送命令（客机内，经命名管道）：

```json
{"cmd":"send_image","target":"filehelper","path":"C:\\Users\\wechat\\test_tiny.png"}
```

DB 结果（`filehelper`，后端 `get_messages` 原文）：

| local_id | kind | md5 | length | cdnbigimgurl | aeskey | 说明 |
|---|---|---|---|---|---|---|
| 60 | image | `be036aec5f45b4c67422cca361dda991` | 99 | `305f020100044b3049020100…` | `0b1bfc99…` | 32×32 PNG，md5 == 本地文件 md5 ✅ |
| 61 | image | `4c02b5c6e652be1af5a7bcd7408cb30e` | 79 | `305f020100044b3049020100…` | `45a5ba25…` | 16×16 PNG，md5 == 本地文件 md5 ✅ |
| 62 | text | — | — | — | — | 文本回归（`send_ret=0x1`）✅ |

local_id=60 的 raw XML 节选（证明上传/CDN 全自动）：

```xml
<msg><img hdlength="99" length="99" hevc_mid_size="0"
 cdnbigimgurl="305f020100044b30490201000204b144ef46…"
 cdnmidimgurl="305f0201…" cdnthumburl="305f0201…"
 aeskey="0b1bfc996694f198ec153f10ba402849"
 cdnthumblength="765" cdnthumbwidth="32" cdnthumbheight="32"
 cdnthumbaeskey="0b1bfc996694f198ec153f10ba402849"
 encryver="1" md5="be036aec5f45b4c67422cca361dda991"/></msg>
```

配套校验：

* `build_only` 探针：`message_vtable = base+0x93AFC08`、`image_type=3`、`teardown_ok=true`、`checks=18/18`；
* 全程微信进程 pid 列表不变（无崩溃）；
* 同 DLL 文本发送（后端 `quick_send`）→ `local_id=62 type=文本`。

---

## 6. 复现步骤（实验机）

```powershell
# 1) 构建（MSVC x64，/guard:cf 必需）
cd _revive\plugin\native && cmd /c build.bat        # 期望 BUILD_EXIT=0

# 2) 部署：先杀微信（DLL 被占用），再替换，再重启注入
#    文件：wxsend.dll -> 客机 C:\Users\wechat\wxsend\wxsend_service.dll
#    注入：loader2.exe --dll ...\wxsend_service.dll --pid <Weixin 主进程 pid>
#    （或直接用 bringup_wechat.py / t_inject_image.py）

# 3) 发图（客机内）
python C:\Users\wechat\wxsend\wxsend_client.py raw ^
  "{\"cmd\":\"send_image\",\"target\":\"filehelper\",\"path\":\"C:\\Users\\wechat\\test_tiny.png\"}"

# 4) 验证（DB 行；type=图片 且 md5 与本地一致即成功）
#    后端 API: get_messages(["filehelper", 5])
```

---

## 7. 已知限制与下一步

1. **图片 >4079 字节不支持**：需要实现 MSVC `std::string` 的 `_Big_allocation` 分支
   （32/16 字节对齐 + 回存原始指针）；或改走 `datasourcepath`（本地路径）让微信自己读文件
   （schema 里存在 `datasourcepath`/`thumbsourcepath` 字段，尚未定位到 ImageMsg 内的偏移）。
2. 本版命令只解析 **PNG**（IHDR）；JPG/GIF 需补宽高解析。
3. 后端/API 尚未切到原生发图（当前后端仍用 UI 剪贴板兜底）；接线后才能替代那 20~40s 的兜底路径。
4. 未做真实联系人/群发送验证（filehelper 已完整证明协议与上传链路）。

> 纪律：本次为**单点、短时**动态验证；微信全程未崩溃，旧版 DLL 已备份在客机
> `C:\Users\wechat\wxsend\wxsend_service.backup_pre_image.dll`，可随时回滚。

---

## 8. R162 更新：大图 + JPG + 后端接线（2026-12-01 深夜，实测）

### 8.1 新增能力

| 能力 | 状态 |
|---|---|
| 图片数据 >4096 字节（真实照片尺寸）| ✅ **已支持**：实现了 MSVC `std::string` 的 `_Big_allocation`（语义见 §4），任意大小（DLL 侧防呆 16 MiB）|
| JPG/JPEG | ✅ 已支持：宽高从 JPEG SOF 段解析（PNG 仍走 IHDR）|
| 后端原生发图 | ✅ 已接线：后端 `send_image()` 优先走原生通道（`transport:"native"`），仅超限/非图片/原生不可用时回退 UI 剪贴板桥 |
| 后端图片上限 | `NATIVE_IMAGE_MAX_BYTES = 8 MiB`（`WECHAT_PILOT_NATIVE_IMAGE_MAX_BYTES` 可覆盖）|

### 8.2 实机证据（filehelper，DB 与本地 md5 逐一对照）

| local_id | 文件 | 大小 | DB `md5` == 本地 md5 | 通道 |
|---|---|---|---|---|
| 65 | test_big_grad.png（320×240）| 127,637 | ✅ `466c6cf3…` | 原生（直连管道）|
| 66 | 同上（第二次）| 127,637 | ✅ | 原生（直连管道）|
| 67 | test_photo.jpg（800×600）| 19,898 | ✅ `e7cdefa9…` | 原生（直连管道）|
| 68 | test_big2.jpg（320×240）| 41,542 | ✅ `4a139c22…` | 原生（直连管道）|
| 69 | test_photo.jpg（经后端 API）| 19,898 | ✅ `e7cdefa9…` | **原生（API → 管道）**，响应 `transport=native`，`image_sent=1`、`fallback=0` |

* 构造快照（大图）：`image_data_size=127637`、`image_data_cap=127647`（即 `_Big_allocation`
  的 `count-1`）、`message_vtable=base+0x93AFC08`、`teardown_ok=true`、`send_ret=0x1`；
* 全程微信进程 pid 列表不变（零崩溃）；
* 后端图片统计：`image_requests=1 / image_sent=1 / image_failed=0 / image_fallback=0`。

### 8.3 部署/回滚要点

* 插件：`build.bat` 出 `wxsend.dll`（453,120 B，SHA256 `34EE9084…`）→ 客机
  `C:\Users\wechat\wxsend\wxsend_service.dll` → 注入 `loader2.exe`；
* 旧 DLL 备份：`wxsend_service.backup_pre_big.dll`（R161 小图版）、
  `wxsend_service.backup_pre_image.dll`（更早的纯文本版）；
* 后端：`native_send.py`（上限 8 MiB、PNG/JPG）与 `api.py`（native 优先 + UI 回退）已部署，
  回滚开关 `WECHAT_PILOT_NATIVE_IMAGE=0`。

### 8.4 仍需注意

* 后端对「`uncertain`（Send 可能已调用）」**绝不回退 UI**，避免同一张图发两遍——这是文本发送三态
  语义的直接沿用；
* 大图上传耗时取决于 CDN（本次 20KB~128KB 均在秒级落库，异步 DB 写入约 1~5 s）；
* 真实联系人/群发送尚未做端到端验证（filehelper 已完整证明协议与上传链路，微信自动上传/CDN 字段齐全）。

---

> 合规提醒：本文仅用于学习研究与互操作性分析，禁止用于他人账号自动化、批量营销/骚扰或任何违法用途。完整条款见 [`DISCLAIMER.md`](../DISCLAIMER.md) 与 [`docs/18`](18-compliance-and-legal.md)。
