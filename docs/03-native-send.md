# 03 · 原生发消息：消息对象与发送器机制

> 结论先行：**微信 4.x 的「发送」是按「消息对象」发的，不是按字符串发的。**
> 只要构造出一个合法的消息对象、放进发送器对象里的 vector，调一次 `SendRva` 即可。
> 本项目已用这个机制在真机实测发出文本（数据库落库为证）。

---

## 1. 发送器对象（Sender）

`SendRva = 0x196D290`（4.2.0.53），入口 13 字节：

```
55 41 56 56 57 53 48 81 EC E0 01 00 00      ; push rbp/r14/rsi/rdi/rbx; sub rsp,0x1E0
```

入口处的关键访问：

```asm
mov  rbx, rdx                  ; arg2
mov  rdi, rcx                  ; arg1 = 发送器对象
call 0x1FC90                   ; 取全局单例
call 0x21290                   ; (singleton, &out)
mov  r14, [rdi + 0x10]         ; ← vector end
mov  rcx, [rdi + 0x08]         ; ← vector begin
```

⇒ **发送器对象布局（最小可用）**：

| 偏移 | 类型 | 含义 |
|---|---|---|
| `+0x08` | `Msg**` | 待发消息 vector 的 begin |
| `+0x10` | `Msg**` | 待发消息 vector 的 end |

内部还会：分配若干临时对象（`AllocateRva 0x776931C`）→ `call 0x2E3340`（发送管线）
→ 一路 RAII 清理（`0x196D760` 是带内联小对象优化的智能指针析构器）。

`SendRva` 本身**不做按类型分发**；类型分发在更上层的构造分发器（见 §5）。

---

## 2. 文本消息对象（744 字节）

| 项 | 值 |
|---|---|
| 对象大小 | **0x2E8 = 744** |
| vtable | `base + 0x9126488`（MessageTable；owner 表 = `-0x90` → 0x91263F8）|
| 基类构造 | `0x775700` |
| 文本构造 | `0x775600`（先调基类，再补文本字段）|

`TextCtor` 反汇编（4.2.0.53）：

```asm
0x77566B  lea  rax, [rip + 0x89B0E16]        ; MessageTable = next_ip + disp = 0x9126488
0x775672  mov  [rsi], rax                    ; 对象 +0 写 vtable
0x775678  movups [rsi+0x758], xmm0           ; 串#1（正文）buf 清零
0x77567F  mov  qword [rsi+0x768], 0          ;         size = 0
0x77568A  mov  qword [rsi+0x770], 0xF        ;         capacity = 15（MSVC SSO）
0x775695  movups [rsi+0x778], xmm0           ; 串#2（@列表）buf 清零
0x77569C  mov  qword [rsi+0x788], 0
0x7756A7  mov  qword [rsi+0x790], 0xF
```

### MSVC `std::string` 读写规则（全程适用）

```c
// 布局：buf/ptr @ +0x00（16B），size @ +0x10，cap @ +0x18，共 32 字节
size_t cap = *(size_t*)(s + 0x18);
const char* p = (cap < 0x10) ? (const char*)s : *(const char**)s;
size_t len = *(size_t*)(s + 0x10);
```

SSO 时（`cap == 15`）内容内联在起始处；否则 `+0` 是堆指针。

### 发送侧真正要填的字段

| 偏移 | 字段 | 说明 |
|---|---|---|
| `+0x000` | vtable | 必须 = `base + 0x9126488` |
| `+0x758` | 正文 std::string | size@+0x768、cap@+0x770 |
| `+0x778` | @列表 std::string | size@+0x788、cap@+0x790 |

> 另外还有一批「数据库/收消息侧」字段（`+0x00C` 类型、`+0x018` from、`+0x038` to、
> `+0x058` talker、`+0x148` msgid、`+0x164` time、`+0x174` local_id、`+0x180` 正文、
> `+0x1C0` raw xml），这些是**实机抓包内容级验证**过的字段，用于「读消息」；
> 发文本时最小配方只需要上面三样（vtable + 两个串）。

---

## 3. 参数对象（Factory）

`FactoryRva = 0x0F590`（4.2.0.53），负责装配发送参数对象：

```asm
0x0F5B7  mov  rsi, rcx                   ; params
0x0F5BC  call 0x1A2250
0x0F5C2  mov  qword [rsi+0x48], 0        ; 与参照版一致的校验字段
0x0F614  mov  qword [rsi+0x88], 0
```

`AllocateRva = 0x776931C`、`FreeRva = 0x7769360`（= Allocate + 0x44）。

---

## 4. 插件形态（已在生产验证）

`wxsend_service.dll` + `loader2.exe` + 命名管道 `\\.\pipe\wxsend`：

```
宿主/后端  --JSON行-->  \\.\pipe\wxsend  -->  DLL（注入 Weixin.exe）
                                              ├─ 分配 sender（含 vector 块）
                                              ├─ 调 TextCtor 构造 744B 对象
                                              ├─ 填正文/@列表
                                              ├─ 把对象塞进 vector
                                              └─ 调 SendRva
```

对外协议（一行 UTF-8 JSON 请求 → 一行响应）：

```json
{"cmd":"ping"}
{"cmd":"status"}
{"cmd":"send","target":"filehelper","text":"hello"}
```

### 三态返回语义（很重要）

| 返回 | 含义 | 是否可回落 |
|---|---|---|
| `ok / sent=true` | 调用成功、已提交 | — |
| `send_ret != 0` | **不代表失败**（微信返回非 0 也可能是成功提交）| 需用数据库验证 |
| `uncertain` | 写成功但读不到（数据库未落库）| **不要重发** |
| `fallback_safe` | 明确失败且可安全回落 | 可以回落 |

> 纪律：**只有 `fallback_safe` 才允许回落重发**；`uncertain` 一律不重发（防重复消息）。

### 实机证据（2026-12-01）

```
注入:  loader2.exe --dll wxsend_service.dll --pid 1560   → ok (weixin base 0x7ffbf6270000)
ping:  {"ok":true,"stage":"service","checks":"18/18"}
send:  {"ok":true,"sent":true,"send_ret":"0x1","delivered":true}
DB  :  filehelper 最新 = {"type":"文本","local_id":32,"create_time":1796113818}
```

---

## 5. 类型分发器（为什么图片不能直接照搬）

上层有一个**构造分发器** `0x2A79600`（size 0x2F67）：

* 用 SSE2 逐字符比较「发送来源标签」字符串
  （`TextMessageSendSource` / `ImageMessageSendSource` / `VideoMessageSendSource` / …）
* 按「类型枚举」跳转（跳转表 RVA `0x95FEA8C`，16 项相对偏移）：

| 枚举 | 分支 RVA | 含义 | 块内动作 |
|---|---|---|---|
| 17 (0x11) | — | 文本（另一入口）| — |
| 21 (0x15) | 0x2A79DAA | **文本** | `call 0x1A0CB70` |
| 22 (0x16) | — | — | — |
| 25 (0x19) | 0x2A79DAA | **图片** | `call 0x1A0D2C0`（工厂）→ ctor `0x1A0D3E0` |
| 32 (0x20) | — | 日志路径 | — |

图片分支还有第二段：`+0xB89` 处 `call 0x1834BC0`（图片消息**拷贝构造**）。

⇒ 图片发送形态是：**手上已有一个合法图片消息对象 → 克隆 → 放进发送 vector**。
`SendRva` 要的是**字段齐全**的图片对象，而图片对象需要的 md5/aeskey/
cdnurl/长度/XML 都由「读图 + 缩略图 + 上传 CDN」流程现场生成
（集中在 `0x2DC6030`，size 0x4E0F 的巨型函数里，构造在 32KB 栈帧上）。

**这就是图片发送的卡点**：不是「加一个 ctor」的量级，而是要把上传流程也复现。
详见 `docs/07-status-and-roadmap.md`。

---

## 6. 图片消息对象（0x800）已确认部分

| 项 | 值 |
|---|---|
| 大小 | 0x800 = 2048 |
| vtable | `base + 0x93AFC08` |
| ctor | `0x1A0D3E0`（内部调基类 `0x775700`）|
| 拷贝构造 | `0x1834BC0`（`ImageMsg(ImageMsg* out, const ImageMsg* src)`）|
| 工厂包装 | `0x1A0D2C0` |
| 5 个 std::string 基址 | `+0x738 / +0x768 / +0x790 / +0x7B0 / +0x7D0`（size 在 +0x10、cap 在 +0x18）|
| 构造后状态 | 5 个串都是 SSO 空串（size=0，cap=15）——**字段值来自上游读图流程** |

---

> 合规提醒：本文仅用于学习研究与互操作性分析，禁止用于他人账号自动化、批量营销/骚扰或任何违法用途。完整条款见 [`DISCLAIMER.md`](../DISCLAIMER.md) 与 [`docs/18`](18-compliance-and-legal.md)。
