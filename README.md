# WeChat 4.x RE Lab（微信 4.x 逆向实验笔记）

> 面向微信 4.x（`Weixin.dll`，实测版本 **4.2.0.53** / 参照 **4.2.0.12**）的
> **进程内接口逆向**实验记录：解包 → 版本定位 → 消息对象布局 → 原生发送 →
> 运行时观察 → 边界与坑。
>
> 本仓库只放**方法、坐标、证据、可复用脚本**，不含任何腾讯二进制文件。
> 所有结论都在真机（VirtualBox 里的 Windows 11 + 正版微信）上验证过。
>
> 📚 **先看技术地图：[`docs/00-technology-overview.md`](docs/00-technology-overview.md)**
> —— 15 个技术领域、关键坐标速查、能力矩阵，一页看完。

---

## 这个仓库能给你什么

| 你能拿到 | 说明 |
|---|---|
| ✅ 微信安装包**解包**流程 | NSIS stub + 尾部内嵌 raw 7z 载荷；定位、CRC 校验、提取 `Weixin.dll` |
| ✅ **版本 profile 定位**方法 | 用「兄弟函数集群 + 字节形态 + vtable 硬关系」把 `Send` / `TextCtor` / `Factory` / vtable 坐标钉死 |
| ✅ **原生发文本**完整配方 | 已实测：构造 744B 消息对象 → 放进发送器 vector → 调 `SendRva`，向文件传输助手发出并落库 |
| ✅ **消息对象字段表** | 744B 文本对象 / 0x800 图片对象的字段与偏移，含实机验证结果 |
| ✅ **内置工具 API 与消息类家族地图** | 35 个 `分类::方法` 工具名 + JSON 字段名；36,655 个 vtable；30 个消息内容类（含图片三兄弟）。见 `docs/11`、`docs/12` |
| ✅ **运行时观察**的安全边界 | 为什么 hook 收消息热路径会崩、`light` 模式怎么写不崩、踩过哪些坑 |
| ✅ 可复用脚本 | `tools/`：PE 读取、xref/call 扫描、逐函数反汇编、调用图、安装包解包 |
| ✅ 踩坑清单 | 四个会让「精确匹配」永远失败的隐蔽 bug，以及 VM/时钟/资源纪律 |
| ✅ **虚拟机自动化与部署运维** | 拓扑（插件 DLL / 后端 / 会话 1 daemon / 宿主编排）、六步幂等部署与回退、健康自检、崩溃恢复手册、探针生命周期、VirtualBox 六个坑。见 `docs/10`（复现环境）、`docs/15`（部署打包）、**`docs/17`（VM 自动化与运维）** |

## 这个仓库**不能**给你什么（实话）

| 拿不到 | 原因 |
|---|---|
| ✅ **原生发图片（已打通）** | 构造 0x800 图片消息对象（`image_data`=原始图片字节）→ 原生 `Send`，微信发送管线**自动**算 md5/生成缩略图/上传 CDN/生成 aeskey。R162 起支持任意大小（MSVC `_Big_allocation` 已实现）与 PNG/JPG；后端已切到原生发图。见 `docs/13` |
| ⚠️ 原生发图剩余边界 | DLL 侧防呆上限 16 MiB、后端上限 8 MiB（可配）；真实联系人/群的端到端发送验证尚未做（filehelper 已证明协议与上传链路）|
| ❌ 稳定可无人值守的收消息 hook | 4.x 的收消息热路径 hook 即使 handler 不触发也曾导致崩溃；目前生产用「读数据库」 |
| ❌ 完整可用插件二进制 | 仓库只放源码/坐标/方法；版本号一变坐标即失效，需要方法论而不是抄地址 |

> ⚠️ **使用前必读：[`DISCLAIMER.md`](DISCLAIMER.md)（免责声明与使用条款）**
>
> 本项目仅用于**个人账号的互操作性研究与学习**，与腾讯公司**无任何隶属或授权关系**；
> 仓库不包含腾讯二进制/源码，**不提供**破解授权、绕过登录/风控/反作弊或付费限制的方法；
> **严禁**用于他人账号自动化、批量加好友/群发营销/骚扰/诈骗、隐私抓取或任何违法用途。
> 微信用户协议通常**禁止**逆向工程与自动化操作，参考本仓库内容**可能导致你的账号被限制、
> 封禁或数据丢失**；动态手段（注入/hook/内存改写）还可能使目标进程崩溃。
> 所有内容按「现状（AS IS）」提供，**作者不承担任何责任**；如权利人认为侵权，
> 请通过 GitHub Issue 联系，核实后及时删除。完整条款见 [`DISCLAIMER.md`](DISCLAIMER.md)。
>
> 📄 治理文件：[DISCLAIMER.md](DISCLAIMER.md)（免责与使用条款）·
> [SECURITY.md](SECURITY.md)（权利通知与下架流程）·
> [CONTRIBUTING.md](CONTRIBUTING.md)（贡献规范）·
> [docs/18](docs/18-compliance-and-legal.md)（合规与法律说明）

---

## 目录

```
根目录
  README.md                      本文件（能/不能给你什么、目录、进展、快速开始）
  DISCLAIMER.md                  免责声明与使用条款（首次使用必读）
  SECURITY.md                    安全/权利通知与下架流程
  CONTRIBUTING.md                贡献规范（禁止提交二进制/真实数据/滥用教程）
  LICENSE                        MIT
  .gitignore                     排除二进制、缓存、日志
docs/
  00-technology-overview.md      ★ 技术总览：15 个领域/坐标速查/能力矩阵（先看这个）
  01-methodology.md              逆向方法论（怎么在这类目标上不迷路）
  02-unpack-and-version-profile.md  微信 4.x 解包 + 版本定位（含 RVA↔文件偏移）
  03-native-send.md              原生发消息：消息对象布局与发送器机制
  04-runtime-observation.md      动态观察：hook 设计、安全边界、崩溃复盘
  05-reusable-modules.md         可复用工具/函数模块说明
  06-pitfalls.md                 踩坑清单（静态 4 条 + 运行时 6 条 + 环境 3 条）
  07-status-and-roadmap.md       当前进度、验证证据、后续路线
  08-clipboard-and-image-pipeline.md  剪贴板(OLE)与图片链路的运行期追踪（最新）
  09-evidence-log.md             可复现证据清单（端到端 / 原生发送 / 链路坐标 / 失败证据）
  10-repro-environment.md        复现环境：虚拟化、版本、注入约定、复位流程
  11-internal-api-tool-layer.md  内置「工具/API」层：message:: / asst:: / favorites:: …（2026-12-01 新）
  12-vtable-rtti-and-content-class-family.md  vtable/RTTI 静态线与 30 个消息内容类（新）
  13-native-image-send.md        ★ 原生发图片：配方 + 实机证据（2026-12-01 打通）
  14-auto-accept-friend-requests.md  ★ 自动通过好友申请：UIA 不可用的真相 + 坐标/HWND 配方
  15-deployment-and-packaging.md   部署与打包：拓扑/一键恢复/回滚/发布清单
  16-r163-live-recv-gate-and-crash-forensics.md  ★ R163 增量：实时收消息 S1 安全闸门 +
                                    指针越界崩溃取证与恢复手册 + 四条静态线修正 + 发布审计
  17-vm-automation-and-ops.md     虚拟机自动化与运维实践（脱敏）：拓扑/部署编排/健康自检/
                                    UI 自动化底座/崩溃恢复/探针生命周期/VBox 六坑/风控注意
  18-compliance-and-legal.md     ★ 合规与法律说明：内容边界/法律框架/平台条款/隐私/下架/
                                    发布自检清单
tools/
  wxre.py            PE/函数表/字符串/引用扫描 基础库
  rtti_vtable_scan.py  用 MSVC COL（RTTI）精确定位 vtable / 反查函数落在哪个 vtable
  vtable_family.py     按共享基类槽位聚类 vtable（消息内容类家族 = 30 个）
  findref.py         xref / calls / disp 三种扫描
  dis_around.py      免 .pdata 的「强制反汇编某个 RVA 附近」
  callgraph.py       全局 call 图 + 反向 BFS（建库仅几秒）
  memindex.py        内存操作数索引（逐指令，重活约 4 分钟）
  extract_wechat.py  从官方安装包提取 Weixin.dll（不执行安装器）
  publish_check.py   发布前仓库卫生自检（编码/二进制/NUL/敏感信息/生成物）
plugin-examples/
  wxtrace.cpp        轻量 IAT 探针示例（只记录调用点 RVA，随后转发原函数）
  wxtrace3.cpp       delay-IAT 数据槽 hook + RtlCaptureStackBackTrace（剪贴板链路）
  build_wxtrace.bat  MSVC 构建脚本（/guard:cf 是硬要求）
```

> 说明：文档里出现的 `C:\Users\wechat\...` 是**复现用虚拟机账号**的路径（示教环境），
> 不是任何个人主机的路径；仓库本身不含二进制与隐私数据。
> 发布前可以跑 `python tools/publish_check.py` 自查（本仓库当前 0 error）。

## 最新进展（2026-12-01 晚）

* **剪贴板链路破解**：微信 UI 是**静态链接的 Qt**，剪贴板走 **OLE**
  （`OleGetClipboard`/`OleSetClipboard` 的 delay-import 槽在 `Weixin.dll`，
  槽 RVA `0xBB6A000` / `0xBB6A018`；Qt 包装函数 `0x25E2530` / `0x25E3260`）。
* 用「**数据槽 hook + 调用栈回溯**」（不改代码段）抓到文本/图片粘贴的完整调用链。
* **图片链路关键坐标**：粘贴落盘 `0xBDA380`→`InputTemp\<uuid>.png`；
  读图 `0x541730`/`0x542200`；business 副本 `0x618580`/`0x6186E0`；
  同时调用后两者的 `0x6181B0` 是「按路径挂图」的头号嫌疑入口。
* 详见 `docs/08-clipboard-and-image-pipeline.md`。
* 之后又做了**入口 inline hook**（`plugin-examples/wxtrace5.cpp`）：确认 `0x6181B0` 是
  「构造空内容对象」的公共构造器（不是挂图入口），挂图链路另有入口
  （`0x619040` / `0x619F20` 或 `0x541730` 的 thunk 调用方）。详见 docs/08 §6.5。
* **端到端已实测**：收文本+图片 → bot 生成回复 → 原生发送（`fallback=0`，数据库 sender_id 可区分方向）。
* **静态新发现①（内置工具/API 层）**：`Weixin.dll` 里有明文可读的
  `message::send_text_message` / `message::send_message` / `asst::list_messages` /
  `favorites::…` 等 **35 个 `分类::方法`** 名字，配套 JSON 字段名
  （`message_type` / `raw_xml` / `sender_id` / `chat_info` …）；每个工具一个 ~0x180 B stub，
  由 `0x2E57430` 在启动时批量注册。详见 `docs/11`。
* **静态新发现②（vtable/RTTI 与消息类家族）**：全文件 **36,655 个 vtable**（微信自家 3.5 万个
  类名被加密）；按共享基类槽位恢复出 **30 个消息内容类**（图片三兄弟
  `0x93AFC08/0x93AFD48/0x93AFE88`），并修正两处历史坐标。详见 `docs/12`。

* **原生发图片已打通（2026-12-01 深夜，R161）**：构造 `ImageMsg`（0x800 控制块 + 0x7F0 body，
  vtable `0x93AFC08`）→ 填 `image_data`=原始图片字节/宽高 → 原生 `Send`，
  **微信发送管线自动完成 md5、缩略图、CDN 上传、aeskey**；filehelper 实机落库
  `local_id=60/61` 两条图片消息，XML md5 与本地文件逐一吻合；同 DLL 文本回归正常。
  命令层新增 `{"cmd":"send_image",...}`。详见 `docs/13-native-image-send.md`。

| ✅ **自动通过好友申请（R162 实测）** | 微信 4.2 的 UIA 树是**空的**，只能截图+坐标点击；完整坐标表、独立弹窗 HWND 陷阱、幂等脚本见 `docs/14` |

* **R162：大图/JPG 也打通了**（2026-12-01 深夜）：从微信自己的 ImageMsg 拷贝构造/析构函数逆出
  MSVC `std::string` 的 `_Big_allocation` 语义（`count=cap+1`，`count≥4096` 时
  `block=Allocate(count+0x27)`、`P=(block+0x27)&~0x1F`、原指针存 `[P-8]`），插件已实现；
  实测 127KB PNG 与 20KB/41KB JPG 原生发送，**DB 里的 md5 与本地文件逐一吻合**；
  后端 `send_image()` 已切到原生（`transport:"native"`，秒级）。详见 `docs/13` §8。
* **自动通过好友申请**（R162）：实测通过一条真实申请（`示例好友/R162-friend-test`）。
  关键发现：微信 4.2 的 **UIA 控件树是空的**（Qt 不暴露内部控件），必须截图+坐标点击；
  `Confirm Friend Request` 是**独立顶层窗口**，必须按它自己的 HWND 点 OK（点主窗口无效）。
  坐标表与幂等脚本说明见 `docs/14`。

* **R163：实时收消息 S1 安全闸门实机通过**（2026-12-01 深夜）：在收消息同步入口
  `0x2ED28C0` 挂「只计数、零解引用」的探针 —— 运行 9 分 56 秒 / 16 次事件 / **零崩溃**，
  且一条**真实入站消息**到达时探针在 **<1s** 内触发（与数据库新行对时）；满 16 次自动卸钩 +
  独立实例复验入口已还原。命名管道协议与生产客户端 `native_recv.py` 打通。
  详见 `docs/09` §9.1。**注意：这只证明"可以用来做触发"，没证明可常驻。**
* **R163 负结果：在 hook 里跟随两级指针取字符串 → 微信崩溃**。同一入口改用记录级 handler
  （先整段拷贝记录、再跟 from/to/content 指针链取字符串）后，第 2 次真实事件即崩溃
  （微信自带错误报告 + Safe Mode，会话保存可重登）。教训：静态字段布局 ≠ 运行期安全，
  生产路径坚持「触发 + 后端读 DB」，不在 hook 内取字符串。详见 `docs/09` §9.2。
* **R163 静态复检**：内置工具层的 registry 是「名→handler」哈希表，**全 DLL 没有按名分派入口**
  （负结果，见 `docs/11` §9）；表情消息的自有字段不是 md5 而是两个 `shared_ptr`+gif 宽高
  （修正，见 `docs/12` §8）。

## 快速开始

```powershell
# 0) 依赖
pip install pefile capstone

# 1) 从官方安装包解出 Weixin.dll（不会安装/运行安装器）
python tools/extract_wechat.py --installer "WeChatWin.exe" --out out/

# 2) 看一眼 PE 与节表
python tools/wxre.py info out/Weixin.dll

# 3) 谁调用了某个 RVA（反向）
python tools/findref.py calls 0x2ED28C0 --limit 5   # 收消息同步入口：稳定命中 1 处

# 4) 调用图（建库几秒）
python tools/callgraph.py --build --from 0x196D290 --depth 2

# 5) 强制反汇编某 RVA 附近（不怕 .pdata 缺记录）
python tools/dis_around.py 0x196D290 256
```

> 所有脚本都用 `--dll` / `--installer` 参数或环境变量传路径，**不含**本机绝对路径。

## 已实测的硬证据（摘要）

| 项 | 值 |
|---|---|
| 目标版本 | 微信 4.2.0.53，`Weixin.dll` 204,154,920 字节，`SizeOfImage = 0xC32A000`，`ImageBase = 0x180000000` |
| 原生发送 | `SendRva = 0x196D290`（13 字节序言 `55 41 56 56 57 53 48 81 EC E0 01 00 00`，size 0x309） |
| 文本对象 | 744B，ctor `0x775600`（内含基类 `0x775700`），正文 `+0x758`，@列表 `+0x778`（MSVC std::string：buf@+0、size@+0x10、cap@+0x18） |
| vtable | message `0x9126488`、owner `0x91263F8`、sender `0x93DFFB8`（`*(SenderTable+16) == base+SendRva`） |
| 分发器 | `0x2A79600`；类型 17/21/22/25/32；文本分支块内 `call 0x1A0CB70`，图片分支 `call 0x1A0D2C0` → ctor `0x1A0D3E0` |
| 实机结果 | 注入 DLL + 命名管道，向 `filehelper` 发文本成功，数据库出现 `type=文本, local_id=32` |

细节与证据链见 `docs/`。

## License

代码部分建议 MIT；文档 CC BY 4.0。**仓库内不得提交腾讯二进制**。
（发布前请按你的实际情况确认 License 与免责声明。）
