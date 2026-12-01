# 10 · 复现环境（实验台）

> 本项目的所有结论都在这个环境里实测。要复现别人的坐标，请尽量对齐版本；
> 换版本坐标会变，但**方法可复用**。

---

## 1. 硬件 / 虚拟化

| 项 | 配置 | 备注 |
|---|---|---|
| 宿主机 | Windows 11（16GB 内存）| 分析 204MB DLL 需要 ~2GB 空闲 |
| 虚拟化 | VirtualBox 7.2.x | 用 **headless** 运行 |
| 客机 | Windows 11 x64 | 4GB 内存 / 128MB VRAM |
| 客机账号 | 本地管理员账号 | 用于注入/签名校验 |
| Guest Additions | 与 VirtualBox 同版本 | `guestcontrol` 依赖它（偶发卡 `starting`，整机重启可恢复）|

> 内存纪律：宿主空闲 <2GB 时不要跑全量反汇编（曾把客机时钟压到滞后 34s）。

## 2. 软件版本

| 软件 | 版本 | 说明 |
|---|---|---|
| 微信 | **4.2.0.53**（主目标）| `Weixin.dll` 204,154,920 字节 / `SizeOfImage=0xC32A000` / `ImageBase=0x180000000` |
| 微信（参照）| 4.2.0.12 | 有公开 profile，用来验证自己的工具链 |
| Python | 3.12（客机）/ 3.12（宿主）| `pefile` / `capstone` / numpy |
| MSVC | VS 2022 或 VS 18（x64）| 构建注入 DLL，**必须 `/guard:cf`**（微信开着 CFG）|
| 7-Zip | 任意新版 | 解安装包内嵌的 raw 7z 载荷 |

## 3. 目录约定（本项目里的位置）

```
工作区/
├─ wechat4-re-lab/                 ← 本仓库（可发布）
│  ├─ docs/                        ← 结论 + 证据
│  ├─ tools/                       ← 可复用脚本（pefile/capstone）
│  └─ plugin-examples/             ← 注入探针模板（C++）
└─ _revive/                        ← 私有实验目录（不进仓库）
   ├─ re/                          ← 目标 DLL 副本 + 所有草稿脚本 + 缓存
   ├─ plugin/trace/                ← 探针源码/构建产物（wxtrace*.cpp）
   ├─ plugin/native/               ← 原生发送 DLL（wxsend_service.dll）+ 注入器
   └─ HANDOFF-*.md                 ← 每阶段交接记录
```

## 4. 会话 1 进程

微信 UI 是 **Qt（静态链接）**，且：

* UIA 树为空 → `uiautomation` 找不到控件
* VirtualBox 没有鼠标注入接口
* 客机内 `SendInput / keybd_event / SetCursorPos / mouse_event` **实测全部无效**
* 唯一有效的点击：**会话 1 进程内 `PostMessage(hwnd, WM_LBUTTONDOWN/UP, 客户区坐标)`**
* 键盘：只能从**宿主机** `VBoxManage controlvm keyboardputscancode`（裸十六进制，如 `e0 5b`）
* 中文输入：会话 1 里写剪贴板 + `Ctrl+F` → `Ctrl+V`
* 会话 1 的启动通道：**Task Scheduler COM**（`TASK_LOGON_INTERACTIVE_TOKEN`）；
  `schtasks /it + /run` 在本机报 `Element not found`，用 COM API 才稳定

> 这些是 UI 兜底方案的基础。**原生接口（进程内调用）不依赖这些**。

## 5. 注入约定

* 注入器：`loader2.exe --dll <dll> --pid <Weixin 主进程>`
* 主进程判定：`Get-Process Weixin | Sort-Object WorkingSet64 -Descending | Select -First 1`
  （微信有 5~6 个 `Weixin.exe`，主窗口属于最大的那个）
* DLL 必须：`/MT` 静态 CRT、`/guard:cf`、x64
* 注入后自检：
  1. 进程还活着（`tasklist`）
  2. 探针日志出现 `ready` 且没有异常
  3. **不要立刻触发业务**，先观察 20~30 秒

## 6. 关键 URL / 端口（本项目内部）

| 服务 | 端口 | 用途 |
|---|---|---|
| 微信后端 API | 随机（`runtime.json`）| 业务 API（`/api/*`，带 X-Token）|
| `imgd_service`（宿主）| 8766 / 8767 | 会话 1 daemon 的反向连接 + HTTP 调用 |
| `image_bridge`（宿主）| 8770 | 客机后端 → 宿主发图桥 |
| 客机 -> 宿主 | `10.0.2.2` | NAT 出站（防火墙不拦）|

## 7. 清理 / 复位流程（本项目踩过的坑）

```text
1) 微信异常（UI 全白 / 掉登录 / 卡搜索页）：
   杀掉全部 Weixin.exe → 重启微信 → 等「左侧会话列表渲染出来」再操作
2) guestcontrol 卡在 "starting"：
   VBoxManage controlvm <vm> poweroff → startvm --type headless（整机重启可清）
3) VM 进 "Automatic Repair"：
   Tab+Enter 进 Advanced options → Choose an option → Continue
4) 注入后 VM 直接 guru meditation：
   controlvm poweroff → startvm，随后重新注入
```

## 8. 最小复现路径（只验证"原生发送"）

1. 解包目标版本 `Weixin.dll`（`tools/extract_wechat.py`）
2. 用参照版本验证工具链（`tools/wxre.py` + `tools/findref.py`）
3. 按 `docs/02` 的方法定位 `SendRva / TextCtor / vtable`
4. 用 MSVC 编译一个最小的注入 DLL（参考 `plugin-examples/wxtrace.cpp` 的 DllMain 形状）
5. 构造 744B 文本消息对象 → 放进发送器 vector → 调 `SendRva`
6. 用**数据库新行**验证（不要只看返回值；微信返回非 0 不代表失败）

---

> 合规提醒：本文仅用于学习研究与互操作性分析，禁止用于他人账号自动化、批量营销/骚扰或任何违法用途。完整条款见 [`DISCLAIMER.md`](../DISCLAIMER.md) 与 [`docs/18`](18-compliance-and-legal.md)。
