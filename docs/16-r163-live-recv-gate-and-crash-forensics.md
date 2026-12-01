# 16 · R163 增量：实时收消息安全闸门、指针越界崩溃取证与发布审计

> **范围声明**：本文只写 2026-12-01 夜 **R163** 这一场的新增结论。
> 既有基础（消息对象字段、发送协议、图片/文件链、收消息三槽、UI 坐标）见
> `docs/03` / `docs/08` / `docs/12` / `docs/13` / `docs/14`，本文**只引用不重复**，
> 全部坐标均已在宿主上静态复核过，所有实测均在 Weixin.dll 4.2.0.53 上完成。

---

## 1. 本场一句话结果

在收消息同步入口 `0x2ED28C0` 上做「只计数、零解引用」的 S1 探针：
**实机通过**（9 分 56 秒 / 16 次事件 / 零崩溃、真实消息 <1s 触发、自动卸钩并校验入口还原）；
紧接着做「记录级 + 跟随两级指针」的 S2 探针：**第 2 次真实事件即把微信搞崩**
（负结果），随后完整恢复并总结出「**hook 内不跟随多级堆指针**」的硬规则。
另外补全/修正了工具层 registry、表情消息字段、文件发送路线、S2 记录布局四条静态线。

---

## 2. 实时收消息：S1 安全闸门（实机）

### 2.1 为什么是 `0x2ED28C0`

* 它是 sync 包处理的**唯一入口**：全文件**唯一**调用者 `0x3AFB690`（`+0x12B4` 处 `E8`），
  上游是协议层回调 thunk，与 Qt/UI 事件循环无交叉。
* 入口 15 字节指纹：`55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC`（随后 `sub rsp,imm32`），
  前 5 字节 `55 41 57 41 56` = `push rbp; push r15; push r14`，**无相对寻址、可整段搬迁**。
* 参数：`RCX` = `vector<0x70>`（收消息记录数组），其余 3 个寄存器参数。

> 对照：`0x1789480`（槽 A）历史上入口 hook 崩过 3 次，第 5 个参数在栈上；
> 本场不碰它。

### 2.2 探针工程（能过闸门的关键细节）

| 机制 | 实现要点 |
|---|---|
| detour | 入口 inline：`E9 rel32` + 196 字节跳板（island 独立可执行内存），先搬 5 字节再跳回 |
| 改字节安全 | `SafeWriteCode`：挂起其它线程、确认没有线程 RIP 落在被改的 5 字节内，才写入 |
| 卸钩/还原 | 恢复原 5 字节后，重新读 15 字节指纹与 4.2.0.53 原值比对 |
| handler 纪律 | **只做原子记账**：`(slot, vec 指针, tid, tick)` 写无锁环形缓冲；不解引用、不分配、不加锁、不做 IO、不调微信函数、整体 SEH 兜底 |
| 重活外移 | 独立 FLUSHER 线程每 400ms 消费环形缓冲：写日志/解析全在这里 |
| 自动卸钩 | 满 `max_dumps` 次（或 `max_seconds` 秒）→ 自动 `Uninstall` 并打印入口已还原 |
| 多实例 | 同一路径 DLL 二次 `LoadLibrary` **不会**重跑 `DllMain` ⇒ 每次注入用**新目录 + 新文件名**（日志按 DLL 名派生：`foo.dll → foo.log`） |

配置（`wxrecv.cfg`，S1 闸门版）：

```
mode=dump
handler=empty
target_rva=0          # 槽 A 不装
target_b_rva=0x2ED28C0
target_c_rva=0
max_dumps=16
```

### 2.3 实测数据（2026-12-01 21:36~21:46）

| 步骤 | 实测输出 |
|---|---|
| 零 patch `validate` | `CHK1 base=0x7ffbd3cd0000`、`CHK2 SizeOfImage=0xc32a000`、`[B/0x2ED28C0] CHK OK target=0x7ffbd6ba28c0 protect=0x20 指纹匹配` |
| 注入 S1 | `[B/0x2ED28C0] INSTALL OK：跳板 @ 00007FFBCD9C0000，196 字节，距 target 0x91e28c5` |
| 运行 9m56s | **16 次事件、0 丢失、0 崩溃**；同期微信 5 个进程 pid 全程不变 |
| 真实消息触发 | 探针 `FLUSH @ 21:42:50.390` ↔ 数据库新行 `local_id=666 @ 21:42:51`（**<1s**，且不在整分钟周期 sync 节拍上） |
| 自动卸钩 | `FLUSHER 已处理满 16 条，自动卸钩` + `槽 B/0x2ED28C0 卸钩成功（入口已还原）` |
| 入口还原复验 | 卸钩后再注入**独立新实例**（零 patch）：`[B/0x2ED28C0] CHK OK … 指纹匹配` ⇒ **RESTORE OK** |
| 管道 | 生产客户端 `native_recv.py` 连 `\\.\pipe\wxrecv`：`ping={"ok":true,"detail":"pong"}`、`stats={captured:12,lost:0}`、`poll` 返回 12 条（handler=empty 全零字段，符合预期） |

观察到的节律：**空闲时周期 sync 约 1 次/分钟**；有新消息/已读等推送时会出现
「非整分钟」的额外触发（本场 21:39:26 / 21:39:40 / 21:41:57 / 21:42:50）。
⇒ 做生产 hint 时必须容忍「一次消息引发多次触发」，由后端读 DB 幂等去重。

### 2.4 协议与可生产性

* `\\.\pipe\wxrecv` 行分隔 JSON：`ping` / `stats` / `poll`，单连接短请求；
  生产客户端 `native_recv.py` 已存在，失败自动回落 DB 轮询（零行为回归）。
* 生产形态（**未在本场落地**）：P0 触发 → FLUSHER 延迟 ~150ms → 管道 hint →
  后端立刻读 DB（`wechatauto` SQLCipher）→ 合并到现有轮询。
* **注意**：本场只验证了「一次性 10 分钟」，**没有**验证常驻数小时稳定性。
  若要常驻，必须先做长时验证 + 看门狗（异常自动卸钩/重启）。

---

## 3. S2-on-P0：跟随两级指针 → 微信崩溃（本场最重要教训）

### 3.1 实验设计

依据静态布局（见 §4.4），在**同一个 P0 入口**把 handler 从 `empty` 换成 `p0rec`：

1. 校验向量头与整段记录可读 → `memcpy` 最多 8×0x70 到环形缓冲（**这一段是安全的**）；
2. 再跟随 `from/to/content` 的**两层指针链**（`rec+off → A(0x18) → +8 std::string* → buf/size/cap`）
   和 `xml` 一层指针，把字符串抄进 256B 槽（**风险在这一段**）。

### 3.2 时间线与证据

```
22:12:22  注入（新构建）→ INSTALL OK
22:13:19  第 1 次 FLUSH：span=0x0（空 vector，周期 sync）→ 未解引用，安全
          （第 2 次事件，真实记录 → 崩溃；日志没有第 2 条 FLUSH）
22:15:15  宿主检测：微信进程整体消失
         客机屏幕：微信自带「错误报告」框（模块 Weixin，错误号
         3FE2E416F3C1DF50A010BB8425C7835898029483F）
         **无 Windows WER 事件、无新 dump**（被微信自己的异常处理器接住）
22:19     关闭错误报告 → Safe Mode 向导（Repeated exceptions occurred …）
22:20     Next×3 → Go to Weixin → 登录页（保存了会话，无需扫码）→ Enter Weixin
22:21     主窗口恢复（5 进程）→ 重注入发送 DLL（native ping ok）→ 重启后端重连
```

### 3.3 根因分析（按可能性）

| # | 假设 | 判断 |
|---|---|---|
| 1 | **hook 内两层指针链解引用到无效/已释放内存**（A 包装对象或 std::string 指针失效；多步 `IsReadable` 之间的 TOCTOU） | **高**：崩点正好在第一条非空记录；blob 拷贝段是连续内存 memcpy，基本不可能崩 |
| 2 | 静态反推的字段布局/类别在运行期不完全成立 | 中：标量偏移来自历史 dump，两层链的语义未做运行期逐字段对照 |
| 3 | stride 不是 0x70（有 0x78 混入） | 低-中：代码有 `span%0x70` 保护，但若跨度恰好是 0x70 倍数而元素实际更小，读字符串会越界到下一条记录 |
| 4 | 环形缓冲越界/竞态 | 低：blob 0x400、最大 8×0x70=0x380，每槽原子 ready |

**结论**：在微信自己的 sync 工作线程里，多级堆指针**不能假设有效**（对象可能已被释放、
布局可能与静态反推不同）。这正是历史入口 hook 反复崩溃的同类机理。

### 3.4 崩溃恢复手册（本场实测可用）

1. 枚举窗口，找 class `#32770`、标题「错误报告」的**独立对话框 hwnd**；
2. 用 `WM_CLOSE` 关它（**不要**猜按钮坐标 PostMessage —— 本场实测点不中）；
3. 出现 «Safe Mode» 向导：`Next` → … → `Go to Weixin`（按钮在登录窗口内，点它自己的 hwnd，
   坐标用**屏幕绝对坐标**）；
4. 登录页若显示账号头像 + `Enter Weixin`（会话已保存）→ 点进入；若要求扫码则需人工；
5. 重新注入发送 DLL（因为微信是全新进程）；重启后端重连（`deploy_backend` 流程）。

> 坑：自动化库的 `click(hwnd=…, x=…, y=…)` 的 x/y 是**屏幕绝对坐标**（内部再减窗口 rect
> 转客户区）。本场传过客户区坐标 → 点到负数位置，弹窗没关掉。

### 3.5 改进设计（下一轮直接照做）

1. **blob-only 探针（`p0raw`）**：hook 里只 `memcpy` 最多 8×0x70 记录，**零指针跟随**；
   FLUSHER 里解析固定偏移标量：type / create_time / local_id / msgid / has_bits，
   与数据库真实行对账。预期零崩溃，可验证「记录里确实有这些字段」。
2. 字符串（from/to/content/xml）**不在 hook 里取**：
   * 生产方案本来就不需要——`hint 触发 + 后端读 DB` 就能拿内容；
   * 若一定要取：单字段、单条、一次性探针，逐字段验证，失败即停，绝不一次跟四条。
3. `max_seconds` 是「正常跑完」的兜底，不是崩溃保护；崩溃保护只能靠
   **不在 hook 里做危险操作**。

---

## 4. 静态线增量（引用旧文，只写修正与新增）

### 4.1 内置工具层 registry：**负结果**（详见 `docs/11` §9）

* registry vtable **`0x92168B8`**（COL `0x92168E0`，类名加密）；工厂 `0xE5D320`
  （`new(0xC8)`，对象体 0xB8，map 成员 `+0x28`）；5 槽：
  dtor `0xE5D770` / Start 注册 `0x2E57430` / setter `0x24DF40` / Teardown `0x2E5C710` /
  query `0x35660→0x35670`。
* 内部是 **FNV-1a 64 哈希表**（basis `0xcbf29ce484222325`、prime `0x100000001b3`），
  掩码 `[obj+0x58]`、桶 `[obj+0x40]`、节点 0xA8（key str `+0x10`、len `+0x20`）。
* 工具数修正为 **40 个**（原记录 35 个；含独立 TU `0x56602E0` 注册的 `cdp` 前缀工具）。
* **强证据表明全 DLL 没有按名分派入口**：map 助手 `0x2E813D0` 只有 1 个 E8 调用点
  （在注册函数内）；掩码访问 29 处里只有 `0x2E5CD04` 属于本 map；vtable 无 invoke 槽；
  handler 只是被存进 map 的指针，静态代码从不调用。
* ⇒ 「进程内按名调用 `message::send_message`」**不可行**；这层是给助手层用的注册表包装，
  继续用 `SendRva 0x196D290` 直发是正确的。

### 4.2 表情消息（type 0x2F）字段修正（详见 `docs/12` §8）

* `body+0x758..0x77F` **不是 md5 区**：`+0x758/+0x768` 是两个 `shared_ptr`（克隆 `0x18357E0`
  引用计数、析构 `0x1835750` 释放两控制块），`+0x778/+0x77C` = gif 宽高；
  表情 pb 注册 `0x1A10460` 只注册这两个 u32，**没有 string/md5 字段**。
* 微信自己发 0x2F = `0x56DE020`：工厂 `0x1B59990` → `+0x118=0x2F` → 写 gif 宽高 →
  **把 MessageRecord `shared_ptr` 拷进 `body+0x120`** → 写目标。全程不写 `+0x758/+0x768`。
* 新坐标：`EmoticonDataInfo` payload（body vtable `0x94DB6D8` / owner `0x918C9E8` / 0x1F8），
  字段 `md5_/type_/emoticon_size_/emoticon_offset_/thumb_size_/thumb_offset_`。
* ⇒ **只构造内容对象会发出空表情**；要发真表情必须带 MessageRecord/EmoticonDataInfo
  （或克隆已有表情消息），比图片难（图片的 `image_data` 会被发送管线自动上传）。

### 4.3 文件发送：三路线判定（详见私有笔记 `zz_K`，结论可公开引用）

* `uploadfile` **不是 CGI**（负结果）；真正上传是 `uploadappattach`（reqid 105 /
  respid 1000000105）或新版 mars C2C 上传（`StartC2CUpload 0x23AF300 ← CdnManager 0xDB9180`），
  **两者都是异步**，必须带 callback/manager（否则错误码 0xFFFFB1DD / 0xFFFFB1DF）。
* `file_info_internal` 结构与校验：`setFileInfoInternal = 0x29EAB20`（taskfactory.cc）：
  `+0x08 filesize`、`+0x10 length((x&~0xF)+0x10)`、`+0x20 filemd5`、`+0x40 buffer`、`+0x60 filepath`；
  校验式 `filepath.empty() && !buffer.empty() && filemd5.empty()` ⇒ **CDN 层允许传 filepath 自己读盘**。
* 但 **AppMessageSendSource 没有本地路径字段**（owner 0x7C0 / body 0x7B0；body ctor `0x1A0E7F0`；
  vtable ctrl `0x93AFCB8` / body `0x93AFD48`；`+0x790` 推测是 appmsg raw XML），
  发送管线里也没有任何上传触发点 ⇒ **「填本地路径自动上传」是负结果**。
* **三路线**：a) 手写 appmsg XML → AppMessageSendSource（**成本最低、最可能可行**，
  唯一缺口是先钉死 `+0x790` 是否 XML，建议 build_only 后单条 filehelper 三态验证）；
  b) filepath 直填 = ❌；c) 显式 CDN 上传 = 最重（1~2 天 + 动态风险）。
  兜底：克隆/转发**已有文件消息**的 XML（零上传）。

### 4.4 S2 记录布局（0x78）与 `0x2ED7540` 入参

* `0x78` 记录 = 类 C（**sizeof 0x70**，vtable `base+0x9244B88`，带 has_bits）+ `u64 ms`（`+0x70`），
  `ms = create_time × 1000`（实锤：`0xA8E090` `imul rax,rax,0x3E8; mov [rdi+0x70],rax`，
  `0xA8B960` 原样拷到 744B 对象 `+0x150`，实机对象 `+0x150 = 0x6B0D97A8*1000` 精确相等）。
* **标量偏移表**（P0 `vector<0x70>` 与 0x78 记录前 0x70 字节同布局）：

| 字段 | 偏移 | 备注 |
|---|---|---|
| vtable | `+0x00` | `base+0x9244B88` |
| from | `+0x08` | 两层链（A 包装对象 0x18 → +8 std::string*） |
| type | `+0x14` | u32 |
| to | `+0x18` | 两层链 |
| content | `+0x20` | 两层链 |
| xml | `+0x38` | **一层**（直接 `std::string*`；空值=哨兵，读出 size=0） |
| create_time | `+0x48` | u32（秒） |
| local_id | `+0x4C` | u32 |
| msgid | `+0x50` | u64 |
| has_bits | `+0x6C` | 15 位表（`0x1019350 CopyFrom`），实机 dump `0x7FFF`/`0x7BFF` |
| ms | `+0x70` | 仅 0x78 记录，= create_time×1000 |

* `0x2ED7540` 入参：`RCX = vector<0x78>*`（begin/end/cap 三指针，不是指针+count）、
  `RDX = &flag`（函数会 `and byte ptr [rdx],al` 写回）、`R8B/R9B` 两个 bool；
  3 个调用点全在 `0x2ED28C0` 内；函数末尾逐元素析构（`call 0x1019920`，stride 0x78）并清空向量
  ⇒ handler 必须**当场拷贝**。
* 重要修正：R162 曾记录「P0 只能拿 msgid/local_id/create_time，无 chat/正文/类型」——
  按本节布局与历史 B dump，**from/to/content/xml/type 都在**（本场 S2 崩溃也说明这些指针确实存在，
  只是**运行期不可安全解引用**）。生产建议：**只取标量**，内容走 DB。

---

## 5. 工程化增量

### 5.1 一键部署自检的 bug 修复

原自检用独立 `NativeSender().ping()`，但后端常驻进程**独占** `\\.\pipe\wxsend`，
独立客户端必然报 `err=231（管道忙）` → 自检永远**假失败**。修复：

* 自检改为**走后端 API**：`get_state` 检查 connected/bot/native_send；深度自检再调
  `quick_send` 发一条文本，轮询 `get_messages` 确认新 `local_id`；
* 顺手修掉脚本最后打印 `✅` 在 GBK 控制台 `UnicodeEncodeError` 的问题（stdout 重配 UTF-8）。
* 实测：`--skip-wechat --verify` 退出码 0，`before=70 → after=71` 确认原生文本送达。

### 5.2 注入 / VBox / 取证 的 6 个坑（本场踩中并修掉）

1. `VBoxManage guestcontrol run --exe cmd -- /c "<含引号命令>"` 会把**引号原样塞进 argv**
   （loader 报 `打不开 DLL（C:\Windows\System32\"C:\...\x.dll"）` error 123）。
   客机路径无空格时**一律不加引号**。
2. `cmd /c "if not exist ... mkdir ..."` 经 guestcontrol 转发**不生效**（目录没建出来）→
   改用 PowerShell `New-Item -ItemType Directory -Force`。
3. 同一路径 DLL 二次 `LoadLibrary` 不重跑 `DllMain` → 每次注入换**新目录 + 新文件名**。
4. 探针日志是 UTF-8，`cmd type` 在 GBK 控制台会乱码 → 取证用
   `VBoxManage guestcontrol copyfrom` 拷回宿主再读。
5. 轮询拷贝日志时若 `copyfrom` 失败，宿主**旧临时文件**会被当成新日志读出（假「已卸钩」）→
   轮询前先删临时文件、copyfrom 后再读。
6. 自动化点击：`click(hwnd, x, y)` 的 x/y 是**屏幕绝对坐标**（内部转客户区）；
   猜按钮坐标不如**枚举窗口找独立 hwnd + WM_CLOSE / PostMessage**。

### 5.3 探针编排脚本（本场产物，可复用）

宿主侧 `t_sync_probe.py`（不随仓库发布，属私有运维脚本）把「探针生命周期」做成子命令：

```
validate   # 零 patch 校验 base/SizeOfImage/入口指纹（安全第一步）
s1         # 只计数闸门（handler=empty，16 次自动卸钩）
s2p0       # 记录级探针（handler=p0rec，本场实测会崩，留作负结果复现）
verify2    # 卸钩后注入独立 validate 实例，确认入口已还原
stop       # restore 实例强制还原（不重启微信）
watch      # 轮询日志直到自动卸钩；同时盯微信存活
```

所有注入都带时间戳目录/DLL 名（避免第 3 条坑），日志可按 DLL 名自动定位。

### 5.4 发布卫生自检工具 `tools/publish_check.py`（本场新增）

本场发布前发现并修掉了一批「不该进仓库」的东西，于是把检查固化成脚本：

* 编码：全部文件必须 UTF-8；**NUL 字节/二进制**文件为 error；
* 敏感：`wxid_*` / 口令样式 / 绝对用户路径 / 内网 IP·端口 等**提示人工复核**；
* 工程卫生：`__pycache__` / `_cache_*.pkl` / `*.dll` / `*.exe` 等生成物为 error；
* 结构：`README.md` / `LICENSE` / `.gitignore` 必须存在；
* 本场修复：一个 md 文件里的 NUL 坏字节、两个工具硬编码本机 DLL 路径、
  两个工具依赖私有 `_findref`（改为公共 `findref`）、真实姓名与真实 wxid 脱敏、
  README 里 `findref calls` 示例改成稳定命中的例子。

```bash
python tools/publish_check.py            # 在仓库根运行；有 error 则退出码非 0
```

---

## 6. 复现命令（本场相关，宿主侧）

```powershell
# 0) 依赖与目标 DLL
pip install pefile capstone numpy
$env:WX_DLL = (Resolve-Path .\Weixin.dll).Path

# 1) 三个静态工具快速自检（本场验证过）
python tools/findref.py calls 0x2ED28C0 --limit 5     # 应命中 1 处（0x3AFB690+0x12B4）
python tools/wxre.py $env:WX_DLL info
python tools/dis_around.py 0x196D290 32               # 发送函数附近

# 2) vtable 家族 / 某函数落在哪些 vtable
python tools/vtable_family.py $env:WX_DLL --seed 0x93AFC08 --slots 1,2,3
python tools/rtti_vtable_scan.py $env:WX_DLL func 0x775B80

# 3) 发布自检
python tools/publish_check.py
```

> 探针注入/卸钩属于动态实验，脚本在私有侧，不在本仓库；本文只公开**设计、坐标与结论**。

---

## 7. 本场新增/修改文件（对外仓库）

```
新增 docs/16-r163-live-recv-gate-and-crash-forensics.md   本文件
新增 tools/publish_check.py                               发布卫生自检
修改 docs/09-evidence-log.md                              §9 S1 实测 + S2 崩溃负结果
修改 docs/11-internal-api-tool-layer.md                   §9 registry 负结果
修改 docs/12-vtable-rtti-and-content-class-family.md      §8 表情字段修正
修改 README.md                                            R163 进展段 + findref 示例
修改 tools/README.md                                      publish_check 条目
修改 tools/callgraph.py / tools/memindex.py               私有 _findref → 公共 findref
修改 tools/delay_imports.py / tools/scan_ff15.py          DLL 路径改 argv/WX_DLL
修改 plugin-examples/README-extra.md                      修 NUL 坏字节
（脱敏）README.md / docs/08 / docs/09 / docs/14            真实姓名、真实 wxid → 占位符
```

---

## 8. 下一步（按风险/性价比）

1. **（低风险）S2 blob-only 探针**：只拷 0x70 记录、解析标量，验证 type/msgid/local_id/create_time；
   不跟任何指针。通过后即可支撑「hint 触发 + 后端读 DB」的低延迟收消息。
2. **（中风险）常驻稳定性**：若要常驻 P0，先跑数小时 + 看门狗（异常自动卸钩）。
3. **（中风险）文件发送**：先静态钉死 `+0x790` 是否 appmsg XML，再 build_only → 单条 filehelper。
4. **（低风险）表情发送**：需要构造/克隆 MessageRecord 或 `EmoticonDataInfo` payload，
   优先级低于文件（复杂度更高、收益相近）。
5. **（零风险）文档沉淀**：把 `zz_M_s2` / `zz_N` 的私有实验记录继续以增量文档形式公开。

---

## 9. 本场新增纪律（旧纪律见 `docs/06`）

1. **hook 里不跟随多级堆指针**：连续内存 memcpy 可以，`ptr→ptr→obj` 不行；
   宁可少拿字段，也不要赌对象还活着。
2. **静态布局 ≠ 运行期安全**：任何字段语义在动态使用前，先用「blob-only」级别验证。
3. **一次只验一个危险动作**：加探针、跟指针、取字符串、发消息，各自单独一次实验。
4. **探针必须能自证还原**：卸钩后要用**独立新实例**校验入口指纹，而不是只信日志。
5. **管道独占是设计不是故障**：`\\.\pipe\wxsend` 被后端占用时，独立客户端报 231 是正常的，
   自检必须走宿主/后端 API。
6. **崩溃也是产出**：这次崩溃给出了「安全边界」的实证；崩溃恢复步骤已固化成手册（§3.4）。

---

> 合规提醒：本文仅用于学习研究与互操作性分析，禁止用于他人账号自动化、批量营销/骚扰或任何违法用途。完整条款见 [`DISCLAIMER.md`](../DISCLAIMER.md) 与 [`docs/18`](18-compliance-and-legal.md)。
