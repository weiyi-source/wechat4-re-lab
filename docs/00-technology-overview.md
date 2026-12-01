# 00 · 技术总览：这个仓库里到底有哪些技术

> 一页看懂全仓库的技术地图：**每个领域一句话结论 + 关键坐标/数据 + 去哪看细节**。
> 全部结论基于 Weixin.dll **4.2.0.53** 实测；版本坐标会随版本变化，**方法论不变**。
> 合规与免责见仓库根目录 [`DISCLAIMER.md`](../DISCLAIMER.md)。

---

## 一、总览（15 个技术领域）

| # | 技术领域 | 一句话结论 | 关键坐标 / 数据 | 详见 |
|---|---|---|---|---|
| 1 | **解包与版本定位** | 安装包 = NSIS stub + 尾部内嵌 raw 7z；版本差异用「兄弟函数集群 + 字节形态 + vtable 硬关系」定位，而不是背地址 | `.text` VA 0x1000/raw 0x400；RVA↔offset 公式；profile 5 件套 | `docs/02` |
| 2 | **文本消息对象与原生发送** | 构造 744B 消息对象 → 放进 sender 的 vector → 调 `Send`，微信自动完成序列化/发送 | `SendRva=0x196D290`；文本类型 `+0x118=1`；接收者 `+0x0B0`；内容 `+0x1C8`；文本 `+0x758`；sender vector `+0x08/+0x10` | `docs/03` |
| 3 | **原生发图片（任意大小 PNG/JPG）** | 构造 `ImageMsg`（0x800 控制块 + 0x7F0 body，vtable `0x93AFC08`）填 `image_data`=原始字节 → 发送管线**自动**算 md5、生成缩略图、上传 CDN、生成 aeskey | ctor `0x1A0D3E0`；factory `0x1CC9160`；`+0x768 image_data`；`+0x788/+0x78C` 宽高；MSVC `_Big_allocation` 语义 | `docs/13` |
| 4 | **vtable / RTTI 静态线** | 全文件 36,655 个 vtable；微信自家 3.5 万个类名被加密；用 COL `pSelf` 自洽识别 vtable、按共享基类槽聚类出 30 个消息内容类 | COL 结构；图片三兄弟 `0x93AFC08/0x93AFD48/0x93AFE88`；工具 `tools/rtti_vtable_scan.py`、`tools/vtable_family.py` | `docs/12` |
| 5 | **内置「工具/API」层（负结果）** | 有一池明文工具名（`message::send_message` 等 40 个）、FNV-1a 名→handler 哈希表；但**全 DLL 没有按名分派入口**，不能进程内按名调用 | 名字池 `0x9669D50`；注册 `0x2E57430`；registry vtable `0x92168B8`；map 助手 `0x2E813D0` 仅 1 个调用点 | `docs/11` |
| 6 | **剪贴板 / 图片链路的运行期追踪** | 微信 UI 是静态 Qt，剪贴板走 OLE；用「delay-IAT 数据槽 hook + 调用栈回溯」抓到完整链路 | OLE 槽 `0xBB6A000/0xBB6A018`；Qt 包装 `0x25E2530/0x25E3260`；粘贴落盘 `0xBDA380`→`InputTemp\<uuid>.png`；读图 `0x541730/0x542200` | `docs/08` |
| 7 | **收消息流水线 & 三个可挂点** | 槽 B `0x2ED28C0`（sync 入口）→ `0x2ED7540`（0x78 批量）→ 槽 C `0x38B7E50`（入库）；生产用**读数据库**最稳 | 三槽 RVA；0x70/0x78 记录布局；SQLCipher 读法；崩溃复盘 | `docs/04` / `docs/09` |
| 8 | **实时收消息 S1/S2（R163）** | S1 只计数探针**实机通过**（9m56s/16 事件/零崩溃/真实消息 <1s/自动卸钩还原）；S2 在 hook 里跟两级指针**会崩微信**（负结果） | P0 入口 15B 指纹 `55 41 57 41 56…`；跳板 196B；记录 `type+0x14/ct+0x48/lid+0x4C/msgid+0x50/has_bits+0x6C`；`ms+0x70=ct×1000` | `docs/16` |
| 9 | **UI 自动化的真相** | 微信 4.2 的 **UIA 控件树是空的**（Qt 只暴露一个 Pane）→ 只能截图 + 坐标；Qt 弹窗是独立顶层窗口，必须对它自己的 hwnd PostMessage | 客户区/屏幕两套坐标；`Confirm Friend Request` 独立 hwnd；按钮像素判据 | `docs/14` |
| 10 | **自动通过好友申请** | 完整坐标路径 + 像素判据 + 异步三态判定（ok/uncertain/failed）；幂等脚本 0 点击退出 | Contacts→New Friends→第一行→Verify Now→弹窗点 OK；客户区坐标表 | `docs/14` |
| 11 | **表情 / 文件发送（静态线）** | 表情：`+0x758/+0x768` 是两个 shared_ptr、`+0x778/+0x77C` gif 宽高，md5 在 `+0x120` MessageRecord；文件：`uploadfile` 不是 CGI、`filepath` 直填是负结果、**手写 XML 最可行** | 表情工厂 `0x1B59990`、发送点 `0x56DE020`；文件上传 `uploadappattach` reqid 105 / mars C2C（均异步）；AppMessage owner 0x7C0/body 0x7B0/ctor `0x1A0E7F0` | `docs/12 §8` |
| 12 | **虚拟机部署与运维工程** | 拓扑=插件 DLL+后端+会话1 daemon+宿主编排；部署 6 步幂等可回退；健康自检走**后端 API**（管道被独占时独立客户端报 231 是正常）；崩溃恢复手册；VirtualBox 六个坑 | 管道独占；`get_state/quick_send/get_messages`；探针五段式；VM 复现环境 | `docs/10` / `docs/15` / **`docs/17`** |
| 13 | **可复用工具链** | 12 个纯 Python 工具（只需 pefile/capstone/numpy）：PE 解析、xref/calls 扫描、强制反汇编、call 图、vtable 扫描、发布自检 | `tools/` 全部可跑；`publish_check.py`=发布卫生 | `tools/README.md` |
| 14 | **方法论与踩坑** | 五步走：锚点→图→签名→反汇编→实机；每个结论要「坐标+反汇编/调用链+复现命令」三件套；工具 bug 会伪装成「版本差异」 | 13 条坑 + 六个隐蔽 bug | `docs/01` / `docs/06` |
| 15 | **合规与治理** | 研究性质、无二进制/无真实数据/无绕过教程；免责、举报下架、贡献规范、发布自检 | 治理文件清单 | `DISCLAIMER.md` / `SECURITY.md` / `CONTRIBUTING.md` / `docs/18` |

---

## 二、关键坐标速查（4.2.0.53）

> 仅列最常用入口；完整字段表见对应文档。**换版本必须重新定位**（用方法论，不要抄地址）。

| 用途 | 符号 / RVA |
|---|---|
| 发送器 Send | `0x196D290` |
| 文本消息 ctor / 对象大小 | `0x775600` / 744 B |
| 文本 owner vtable | `0x93DFFB8` |
| 图片消息 body vtable / owner vtable | `0x93AFC08` / `0x93AFB78` |
| 图片 ctor / MakeShared 工厂 | `0x1A0D3E0` / `0x1CC9160` |
| 表情消息工厂 / 微信自发 0x2F | `0x1B59990` / `0x56DE020` |
| AppMsg 内容类 vtable / ctor | `0x93AFD48` / `0x1A0E7F0` |
| 收消息 sync 入口（P0） | `0x2ED28C0`（唯一调用者 `0x3AFB690`） |
| 0x70→0x78 转换 / 0x78 批处理 | `0x2ED3990` / `0x2ED7540` |
| 入库包装（槽 C） | `0x38B7E50` |
| 内置工具注册入口 | `0x2E57430` |
| registry vtable / 工厂 | `0x92168B8` / `0xE5D320` |
| 剪贴板 OLE 延迟槽 | `0xBB6A000` / `0xBB6A018` |
| 图片粘贴落盘 / 读图 | `0xBDA380` / `0x541730`、`0x542200` |

---

## 三、能力矩阵（能做什么 / 不能做什么）

| 能力 | 状态 | 说明 |
|---|---|---|
| 解包 + 版本定位 | ✅ 方法可复用 | 换版本重新定位工作量约 0.5~1 天 |
| 原生发文本 | ✅ 生产可用 | 实机 DB 可验证 |
| 原生发图片（任意大小 PNG/JPG） | ✅ 生产可用 | 自动 md5/缩略图/CDN 上传 |
| 原生发表情 | ⏸ 需 MessageRecord/EmoticonDataInfo | 只填内容对象会发空表情 |
| 原生发文件 | ⏸ 手写 XML 最可行 | 必须先钉死 `+0x790` 语义 |
| 收消息（读 DB） | ✅ 生产在用 | 延迟取决于轮询 |
| 实时收消息（进程内 hook） | ⚠️ S1 触发点已验证安全 | 内容提取需 blob-only，再验证 |
| 好友自动通过（UI 坐标） | ✅ 实测可用 | 受分辨率/DPI/窗口影响 |
| 加好友/进群等原生接口 | ❌ 未找到可用进程内入口 | 见 docs/14 §7 |
| 内置工具层调用 | ❌ 负结果 | 无按名分派入口 |
| 无人值守常驻 hook | ❌ 不建议 | 崩溃风险与平台风控 |

---

## 四、几组最有代表性的硬数据

1. **原生发图**：127,637 B PNG / 19,898 B JPG / 41,542 B JPG 均发送成功，
   DB 里的 XML `md5` 与本地文件逐一吻合；后端 `transport:"native"`，16ms 级。
2. **S1 闸门**：9 分 56 秒、16 次事件、0 丢失、0 崩溃；真实入站消息
   `FLUSH @21:42:50.390` ↔ DB `local_id=666 @21:42:51`（<1s）。
3. **S2 崩溃**：第 2 次真实记录事件即崩（微信自带错误报告，无 WER dump），
   Safe Mode 恢复后会话仍在——**证明"hook 内不做多级指针解引用"是硬规则**。
4. **vtable 统计**：36,655 个 vtable；仅 1,042 个类名明文；消息内容类家族 30 个。
5. **工具层**：40 个工具名；哈希表 find 助手全 DLL 仅 1 个调用点 ⇒ 无外部入口。

---

## 五、按"想做什么"找入口

| 你想… | 先看 | 再动手 |
|---|---|---|
| 换一个微信版本重新定位 | `docs/01` 五步法 + `docs/02` | 跑 `tools/wxre.py` / `findref.py` / `callgraph.py` |
| 学原生发送的原理 | `docs/03` | `tools/dis_around.py 0x196D290` |
| 做发图片功能 | `docs/13` | 字段表 + `ImageMsg` 构造配方 |
| 研究收消息链路 | `docs/04` / `docs/09` | 用 S1 闸门方法先验证安全性（`docs/16`） |
| 做 UI 自动化 | `docs/14`（先接受"UIA 是空的"） | 截图+坐标，不要依赖 UIA |
| 搭可恢复的运行环境 | `docs/15` / `docs/17` | 六步部署 + 健康自检 + 崩溃恢复手册 |
| 发布/贡献内容 | `CONTRIBUTING.md` | 跑 `python tools/publish_check.py` |
| 了解风险与边界 | `DISCLAIMER.md` / `docs/18` | — |

---

> 合规提醒：本文仅用于学习研究与互操作性分析，禁止用于他人账号自动化、批量营销/骚扰或任何违法用途。
> 完整条款见 [`DISCLAIMER.md`](../DISCLAIMER.md) 与 [`docs/18`](18-compliance-and-legal.md)。
