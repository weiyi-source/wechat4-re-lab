# 11 · 微信 4.x 内置「工具/API」层（2026-12-01 发现）

> 目标版本：微信 **4.2.0.53**，`Weixin.dll` 204,154,920 B，`ImageBase=0x180000000`。
> 本文所有 RVA 只对 4.2.0.53 有效。**全部是静态结论**（没有注入、没有 hook、零风险）。

---

## 1. 一句话结论

`Weixin.dll` 里存在一层**明文可读的内部工具 API**：`message::send_text_message`、
`message::send_message`、`message::list_messages`、`asst::list_messages`、
`favorites::*`、`contact::*`、`setting::*`、`sns::*`、`voip::*`……
名字以 `分类::方法` 的字符串形式出现，配套还有 JSON 字段名
（`message_type` / `raw_xml` / `sender_id` / `chat_info` / `keyword` …），
说明它是一套 **JSON 驱动的进程内工具调用层**（与微信"小微 AI 助手"的功能对得上：
`asst` = assistant、`Xiaowei` 提示语、`assistantproxy-bin` CGI 等）。

**它是不是我们能直接调用的"插件接口"？** 目前**不能下结论**：
没有导出表项、没有直接 E8 调用者、工具是靠一张 `.rdata` 注册表在启动时注册的。
但这是本项目第一次看到**明文语义**的微信消息接口，价值很高，后续值得单独攻。

---

## 2. 字符串池：`0x9669D50 – 0x966A3E8`（`.rdata`）

一轮扫描（`?AV` 之外，`^[a-z]+::[a-z_]+$`）在 `.rdata` 找到 35 个工具名，
它们**连续排在一段 ~1.7 KB 的字符串池里**：

| 命名空间 | 方法 |
|---|---|
| `favorites::` | create_notes · create_rich_note · delete_note · get_note_detail · get_rich_note_detail · get_recent_notes · get_recent_rich_notes · search_favorites · set_note_top · update_note · update_rich_note |
| `setting::` | configure_theme_mode · configure_translation_language · get_chat_font_size · set_chat_font_size · get_poi · get_user_account_info · set_interface_language |
| `contact::` | search_contacts_by_pinyin · search_contacts · getcontact |
| `asst::` | list_messages · search_messages |
| `message::` | list_messages · get_messages_around · open_chat · search_messages · **send_message** · **send_text_message** · revoke_message |
| `sns::` | create_moments · fill_moments_text |
| `voip::` | answer_voice_call · make_voice_call |
| `general::` | can_handle_rich_text_links |

同一段池子里还混着**参数/返回字段名**（JSON 语义的直接证据）：

```
keyword · keyword_results · sessions · is_group · my_group_nickname · svr_id
message_type · message_subtype · sender_id · sender_name · raw_xml
chat_info · message_id · fail_reason
```

复现：

```powershell
python tools/wxre.py <Weixin.dll> strfind "message::send_text_message"
python tools/wxre.py <Weixin.dll> strxref 0x966A328      # 谁引用了这个字符串
```

---

## 3. 每个工具 = 一个 ~0x180 字节的 stub，形态完全一致

`message::` 的 7 个 stub 连续排在 `0x2E5A3D0 – 0x2E5B150`：

| stub RVA | 工具名 |
|---|---|
| `0x2E5A3D0` | `message::list_messages` |
| `0x2E5A5C0` | `message::get_messages_around` |
| `0x2E5A7B0` | `message::open_chat` |
| `0x2E5A990` | `message::search_messages` |
| `0x2E5AB80` | `message::send_message` |
| `0x2E5AD70` | `message::send_text_message` |
| `0x2E5AF60` | `message::revoke_message` |

反汇编 `0x2E5A3D0`（list_messages）得到的固定形态：

```asm
; rcx = 注册表/上下文（原样透传）
alloc 8 bytes; store 0x100000000          ; 引用计数=1 的共享小对象
std::string category = "message"           ; SSO，7 字节
alloc 0x20; std::string name = "message::list_messages"   ; 22 字节堆串
lea rdx, [name]; lea r8, [category]; lea r9, [shared_obj]
mov rcx, rsi                               ; 透传上下文
call 0x2E730C0                             ; ← 每个工具各自的「注册/执行包装器」
```

`send_text_message`（`0x2E5AD70`）骨架逐条相同，只有两处不同：
名字串是 26 字节的 `message::send_text_message`，且尾部调用 **另一个** 包装器 `0x2E78800`。

⇒ 每个工具都有自己的包装器函数，签名统一为
`wrapper(ctx, const std::string* name, const std::string* category, shared* out)`。

---

## 4. 注册入口：`0x2E57430` 一次注册 35 个工具

`0x2E57430`（size `0x2DF`）从 `0x2E57622` 起是一长串**完全相同形态**的调用：

```asm
mov rcx, rdi                       ; 同一个上下文对象
call 0x2E592A0 … 0x2E5BFD0         ; 依次注册 favorites/setting/contact/message/… 的工具
```

其中就包括本文第 3 节的 7 个 `message::` stub（`call 0x2E5A3D0` … `call 0x2E5AF60`），
而 `sns::` / `voip::` / `general::` 的工具也在同一串里。

**它是谁调用的？** 没有 E8 调用者（不是被直接 call 的），但全文件只有 **1 处绝对指针**
指向它：`.rdata` RVA `0x92168C0`，所在结构从 `0x92168B0` 起是 5 个代码指针：

```
0x92168B0: RVA 0xE5D770
0x92168B8: RVA 0x2E57430   ← 注册全部工具
0x92168C0: RVA 0x24DF40
0x92168C8: RVA 0x2E5C710
0x92168D0: RVA 0x35660
```

（`0x24DF40` 与 `0x35660` 也出现在本文档 12 的 `SessionManager::Service` vtable 里，
说明这张表与"服务/模块"注册机制共享同一批基础设施。）

⇒ 工具是**启动时按表注册**的；注册进哪个全局 registry、registry 的"按名调用"分派函数在哪，
是本层下一步要解决的问题。

---

## 5. JSON 语义的两个直接证据

| 函数 | 引用字段 | 判断 |
|---|---|---|
| `0x2E745A0`（size `0x2FD`）| `message_type`、`message_subtype`、`sender_id`、`raw_xml` | `list_messages` 的**返回消息序列化**（一条消息 → 一组 JSON 字段）|
| `0x2E77350`（size `0x157`）| `chat_info` | `send_message` / `send_text_message` 的**入参解析**（取会话标识）|

字段名不是随手写的：`raw_xml` 意味着这层 API 可以读写**原始消息 XML**，
`message_type`/`message_subtype` 意味着可以指定消息类型。

---

## 6. 对"发图片"意味着什么（负结果也要写清）

* 35 个工具里**没有任何图片/媒体专用工具**（没有 `image::`、`send_image`）；
* `message::send_message` 是通用入口，理论上可带 `message_type` + `raw_xml`；
  但图片消息的 `raw_xml` 需要 **cdnurl / aeskey / md5 / length** 这些"上传之后"才有的字段，
  而这层 API 看不出有"读本地文件→上传 CDN"的能力；
* ⇒ **它不能直接替代「原生发图片」**。图片仍要回到 docs/08 的链路（对象构造 + 上传状态）。

---

## 7. 可复现命令

```powershell
# 1) 找工具名
python tools/wxre.py <Weixin.dll> strfind "message::|asst::|favorites::|sns::|voip::"

# 2) 找引用这些名字的 stub（RIP-relative）
python tools/wxre.py <Weixin.dll> strxref 0x966A328

# 3) 找注册入口的调用者
python tools/findref.py calls 0x2E57430 --limit 20

# 4) 反汇编一个 stub / 注册函数 / 序列化函数
python tools/dis_around.py <Weixin.dll> 0x2E5A3D0 400
python tools/dis_around.py <Weixin.dll> 0x2E57430 760
python tools/dis_around.py <Weixin.dll> 0x2E745A0 780
```

> 备注：`dis_around.py` / `wxre.py dis` 的 `--len` 接受十进制字节数。

---

## 8. 下一步（本层）

1. 找到 registry 全局对象：运行期扫描「包含 35 个工具名字符串指针或 stub 指针的结构」；
2. 找 registry 的**按名分派**虚函数/回调（工具元数据里应该有 handler 指针）；
3. 若可分派：用 `message::send_message` + 一份合法 `raw_xml` 做一次**只读风险最低**的验证
   （例如对 filehelper 发一条系统/文本类 XML），证明这层 API 能被进程内调用；
4. 再评估它对"发图片/收消息"的实际价值。

> 纪律不变：这层目前**只做了静态阅读**，没有注入任何探针；下一步若上动态，仍然是一次性、短时、
> 单点验证，不在热路径上常驻。

---

## 9. R163 复检：registry 是「名→handler」注册表，**全 DLL 无按名分派入口**（负结果）

R162 的 §8 留了三个问题（全局对象/分派函数/能否进程内调用）。R163 静态复检结论：

* **registry 对象**：vtable **`0x92168B8`**（COL `0x92168E0`，pSelf 自洽；类名同样被加密）。
  5 个槽位：dtor `0xE5D770` / **Start 注册 `0x2E57430`** / setter `0x24DF40` /
  Teardown `0x2E5C710` / query-thunk `0x35660→0x35670`。工厂 `0xE5D320`（`new(0xC8)`，
  对象体 `0xB8`，map 成员 `obj+0x28`）。
* **内部结构是哈希表**：键 = `分类::方法` 字符串，FNV-1a 64
  （basis `0xcbf29ce484222325` / prime `0x100000001b3`），掩码 `[obj+0x58]`、桶 `[obj+0x40]`、
  节点 `0xA8`（key string `node+0x10`，len `node+0x20`）。
* **工具总数修正**：实际 **40 个**（R162 数到的 35 个之外，还有 1 个在独立 TU
  `0x56602E0` 注册的 `cdp` 前缀工具等）。注册链：`0x2E57430` → 40 个 per-tool 注册函数
  → 各自安装包装器 → 统一 `0x2E5CC00`(find-or-insert) / `0x2E813D0`(map find)。
* **按名分派 = 不存在（强证据）**：
  1. map find/insert 助手 `0x2E813D0` 全 DLL **只有 1 个 E8 调用点**（`0x2E5D0C9`，就在注册函数内）；
  2. 掩码访问形态 `and r64,[reg+0x58]` 全文件 29 处，**只有 `0x2E5CD04` 属于本 map**；
  3. vtable **没有 invoke 槽**；所有 handler 只是被存进 map 的函数指针，**本 DLL 静态代码从不调用**。
* ⇒ **「进程内按名调用 `message::send_message` / `list_messages`」不可行**。
  这层是给「AI/助手」用的注册表包装层（外部消费者在别的进程/别处），
  继续用 `SendRva 0x196D290` 直发是正确的；工具层只是「JSON→会话发送」包装，
  不比原生路径更安全或更通用。

> 复现命令（宿主静态，零注入）：
> `python tools/findref.py calls 0x2E57430 --limit 20`、
> `python tools/rtti_vtable_scan.py <Weixin.dll> func 0xE5D770`、
> `python tools/dis_around.py 0x2E5CC00 512`。

---

> 合规提醒：本文仅用于学习研究与互操作性分析，禁止用于他人账号自动化、批量营销/骚扰或任何违法用途。完整条款见 [`DISCLAIMER.md`](../DISCLAIMER.md) 与 [`docs/18`](18-compliance-and-legal.md)。
