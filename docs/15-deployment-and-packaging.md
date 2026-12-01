# 15 · 部署与打包：一台宿主 + 一台客机的可复现形态（R162）

> 目标版本：微信 **4.2.0.53**（`Weixin.dll`，Windows 11 客机）。
> 本文说明这套「原生插件」实际是怎么落地的、每个部件负责什么、如何一键恢复、
> 以及回滚手段。仓库里**不含任何腾讯二进制**，只描述结构与脚本职责。

---

## 1. 拓扑

```
┌──────────────────────── 宿主（Windows） ────────────────────────┐
│  编排/控制面                                                    │
│   ├─ wxauto.py              宿主编排库（截图、VBox 键盘、像素判据）│
│   ├─ imgd_service.py        8766/8767：客机会话1 daemon 的桥     │
│   ├─ image_bridge.py        8770：UI 剪贴板发图兜底桥（大图/非图）│
│   ├─ deploy/deploy_all.py   一键恢复/部署编排                     │
│   └─ 分析工具：re/wxre.py、_findref.py、wechat4-re-lab/tools/*   │
└───────────────┬──────────────────────────────────────────────────┘
                │ VBoxManage guestcontrol / 反向 TCP
┌───────────────▼──────────── 客机 WeChatPilot ────────────────────┐
│  会话 1（交互桌面）                                              │
│   ├─ imgd.py                daemon：窗口/点击/剪贴板/DB 查询      │
│   ├─ wechat 主进程          注入 wxsend_service.dll               │
│   │    └─ 命名管道 \\.\pipe\wxsend ← JSON 命令                    │
│   └─ 后端（headless）       app.py + api.py + native_send.py      │
│        └─ HTTP 127.0.0.1:<port>（runtime.json 里有 port/token）   │
└──────────────────────────────────────────────────────────────────┘
```

关键点：**发送走进程内原生调用**（注入 DLL → 构造消息对象 → 调微信自己的 Send），
**接收走数据库**（后端轮询 `message__message_0.db`），**图片上传由微信自己完成**。

---

## 2. 四个部件与职责

| 部件 | 位置 | 职责 | 状态 |
|---|---|---|---|
| `wxsend_service.dll` | 客机 `C:\Users\wechat\wxsend\`，注入微信主进程 | 命名管道 JSON 服务：`ping/status/send/send_image/shutdown`；构造消息对象并调原生 Send | ✅ 生产在用 |
| 后端 | 客机 `C:\Users\wechat\WeChatPilot\backend\` | 读 DB 收消息、AI 回复、HTTP API（`quick_send`/`send_image`/…）、自动回复 bot | ✅ 生产在用 |
| 会话 1 daemon | 客机 `C:\Users\wechat\imgd.py` + 宿主 `imgd_service.py` | 截图、坐标点击、剪贴板、DB 查询；UI 兜底与好友自动通过的底座 | ✅ |
| 宿主编排 | `_revive/` 下若干脚本 | 启动/注入/像素判据/VBox 键盘/一键部署 | ✅ |

DLL 的配置：`wxsend.cfg`（`mode=service`、`allow_send=1`、`pipe=wxsend`），改配置必须重启微信重新注入。

---

## 3. 一键部署/恢复

私有侧 `_revive/deploy/deploy_all.py`（详见该目录 README）：

```
1) VM 检查（可 --start-vm headless 启动）
2) 宿主服务：imgd_service(8766/8767)、image_bridge(8770) —— 未跑则后台常驻拉起
3) 客机会话1 daemon：restart_imgd.py
4) 微信：重启→登录→注入 wxsend_service.dll（bringup_wechat.py；截图判据误报时自动回退手动注入）
5) 后端：备份+推送 native_send.py（deploy_backend.py 不会推它！）+ api.py → deploy_backend.py
6) 自检：daemon 健康 + 原生 ping（--verify 时再真发一条文本）
```

最小手工等价命令（出问题时的保底顺序）：

```powershell
cd _revive
Start-Job { python imgd_service.py }        # 8766/8767
Start-Job { python image_bridge.py }        # 8770（UI 兜底才需要）
python restart_imgd.py                      # 客机会话1 daemon
python bringup_wechat.py --force            # 重启微信 + 注入 DLL
# 若 bringup 卡在截图判据：确认主窗口存在后
python t_inject_image.py                    # 手动注入 + native ping
python deploy_backend.py                    # 后端（先手动推送 native_send.py）
```

---

## 4. 可复现验证清单

| 验证 | 命令 | 期望 |
|---|---|---|
| 原生通道存活 | 客机 `NativeSender().ping()` | `ok:true, detail:"pong"`，checks 18/18 |
| 文本发送 | 后端 `quick_send(chat, "text")` 或管道 `{"cmd":"send"}` | API `native:true`；DB 新增 `type=文本` 行 |
| 图片发送（小图）| 管道 `{"cmd":"send_image"...}` / 后端 `send_image()` | `sent:true`；DB 新增 `type=图片`，XML md5 与本地一致 |
| 图片发送（大图/JPG）| 同上（≤8 MiB、PNG/JPG）| 同上；`image_data_cap = (len+16)&~15 - 1` |
| 收消息 | 后端轮询 DB | 1~5 s 内出现新行并触发自动回复 |
| 好友自动通过 | `_revive/t_friend_auto.py --status/--once` | 无申请时 0 点击返回；有申请时走截图+坐标通过 |

关键原生坐标（4.2.0.53）见 `docs/03`（文本）、`docs/13`（图片）、`docs/14`（好友 UI 坐标）。

---

## 5. 回滚与风险控制

| 风险 | 控制手段 |
|---|---|
| 新 DLL 不稳定/崩溃 | 客机保留历史版本备份（`wxsend_service.backup_pre_big.dll` = 小图版、`backup_pre_image.dll` = 纯文本版）；覆盖回去 + 重启微信即可 |
| 原生图片输出异常 | 后端设 `WECHAT_PILOT_NATIVE_IMAGE=0` 全部回 UI 桥；或还原 `api.py.bak-*`、`native_send.py.bak-*` |
| 发送语义不确定 | 三态 `ok / uncertain / fallback_safe`：`uncertain` **绝不重试、绝不回退 UI**（防重复发送）|
| 注入/钩子风险 | 不常驻 hook 热路径；动态探针一次性、抓满即卸；重启微信是万能复位 |
| 版本升级 | 所有 RVA 只对 4.2.0.53 有效；换版本必须按 `docs/02` 重新定位并更新 profile |

---

## 6. 打包清单（发布 GitHub 时放什么/不放什么）

**放**：文档（docs/01~15）、工具（tools/*.py）、探针示例（plugin-examples/*.cpp + build bat）、
本部署说明、证据日志、复现环境说明。

**不放**：`Weixin.dll` / 安装包 / 注入后的 DLL 产物 / 客机镜像 / 任何腾讯版权文件。
本项目的部署脚本假定「你自己从官方安装包提取 DLL 并搭好实验机」（见 `docs/10`）。

---

> 合规提醒：本文仅用于学习研究与互操作性分析，禁止用于他人账号自动化、批量营销/骚扰或任何违法用途。完整条款见 [`DISCLAIMER.md`](../DISCLAIMER.md) 与 [`docs/18`](18-compliance-and-legal.md)。
