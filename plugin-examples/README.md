# plugin-examples · 注入探针示例

本目录只放**示例源码**，不含任何编译产物或腾讯二进制。

## `wxtrace.cpp` — 只读 IAT 探针

用途：定位「微信内部哪段代码在读剪贴板 / 读图片文件」。
做法：只替换主 exe / `Weixin.dll` 的 **IAT** 项，不改代码段，每次调用记录
「模块名+0xRVA + 关键参数」后立即转发原函数。

被 hook 的 API：

| API | 能回答什么 |
|---|---|
| `kernel32!CreateFileW` | 微信在发送图片时**从哪个函数读哪个本地文件** |
| `user32!GetClipboardData` | 用户按 Ctrl+V 后，**哪段代码在取剪贴板**（粘贴处理函数） |
| `user32!SetClipboardData` | 谁在写剪贴板（可选） |

日志：`%USERPROFILE%\wxtrace.log`（上限 4000 行，超过后只是转发不记录）。

### 构建

```powershell
build_wxtrace.bat
```

要求：

* MSVC x64（VS 2022 / 2019）
* **必须 `/guard:cf`**（微信开着 Control Flow Guard，未插桩的 DLL 可能拒绝加载）
* `/MT` 静态链接 CRT（避免目标机缺运行库）

### 使用（在你自己隔离的虚拟机里）

```text
1) 把 wxtrace.dll 放进客机（例如 C:\trace\）
2) 用你自己的注入器把 DLL 注入 Weixin.exe 主进程
3) 先什么都不做，观察 wxtrace.log 只有 attach/ready 两行 → 说明无副作用
4) 手动做一次目标操作（例如在微信里粘贴一张图片）
5) 读日志：找到 callers 的 `模块名+0xRVA`，这就是下一步静态分析的目标
```

### 安全约定（照抄这几条）

1. hook 里**不做阻塞 IO / 不分配 / 不加锁**（本示例只写预开的文件句柄）
2. 有重入保护（`InterlockedCompareExchange`）
3. 有日志上限，抓够了就只转发
4. 注入后先验证无害，再触发业务操作
5. 只在隔离虚拟机里做，别在自己日常机上

> ⚠️ 若日志出现 `HOOK ... NOT FOUND`，说明微信是动态解析该 API（GetProcAddress），
> IAT 里没有这一项——需要换 inline hook 或换目标 API。
