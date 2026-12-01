# tools · 可复用脚本

> 全部脚本只用 `pefile` + `capstone`（+ 少数用 numpy），**不需要 IDA/Ghidra**。
> 目标 DLL 一律通过参数或环境变量传入，仓库里不含任何腾讯二进制。

```bash
pip install pefile capstone numpy
```

准备目标文件（自己从官方安装包提取，见 `docs/02-unpack-and-version-profile.md`）：

```powershell
python extract_wechat.py --installer "WeChatWin_4.2.0.53.exe" --out .
# 得到 Weixin.dll
$env:WX_DLL = (Resolve-Path .\Weixin.dll).Path     # 之后所有脚本共用
```

| 脚本 | 作用 | 典型命令 |
|---|---|---|
| `extract_wechat.py` | 从官方安装包提取 `Weixin.dll`（不运行安装器）| `python extract_wechat.py --installer X.exe` |
| `wxre.py` | PE/函数表/字符串/引用 综合工具 | `python wxre.py $env:WX_DLL info`<br>`python wxre.py $env:WX_DLL strfind "SendMsg"`<br>`python wxre.py $env:WX_DLL findfunc 0x196D290` |
| `findref.py` | `refs` / `calls` / `disp` 三种扫描（mmap 分块，峰值 <100MB）| `python findref.py calls 0x2ED28C0 --limit 5`<br>`python findref.py refs 0x9126488`<br>`python findref.py disp 0x180 --limit 30` |
| `dis_around.py` | 免 `.pdata` 边界，强制反汇编某 RVA 前后（自动找指令边界）| `python dis_around.py 0x196D290 256` |
| `callgraph.py` | 全局 call 图 + 正/反向 BFS（建库只要几秒）| `python callgraph.py --build --from 0xA8DEB0 --depth 2` |
| `memindex.py` | 逐指令的「内存操作数位移」索引（重活 ~1–3 分钟）| `python memindex.py --verify` |
| `rtti_vtable_scan.py` | 用 MSVC RTTI（COL 的 `pSelf` 自洽）精确识别 vtable / 反查函数所属 vtable | `python rtti_vtable_scan.py <dll> func 0x23D3150` |
| `vtable_family.py` | 按共享基类槽位聚类 vtable（消息内容类家族）；全量 vtable 统计 | `python vtable_family.py <dll> --seed 0x93AFC08 --slots 1,2,3` |
| `publish_check.py` | 发布前仓库卫生自检：UTF-8/NUL/二进制、敏感信息 warning、生成物 error、必需文件 | `python publish_check.py`（仓库根运行，0 error 才发布）|

## wxre.py 子命令速查

```
info                         PE 概况（节表/导入/延迟导入/异常表/函数数）
funcs                        导出 .pdata 函数边界表（带缓存）
str [--utf16] [--min N]      导出字符串表
strfind <regex>              字符串搜索
strxref <rva> | --re <pat>   找引用这些字符串的代码（RIP-relative）
callers <rva>                找所有 call 到该地址的调用点
findfunc <rva>               该地址属于哪个函数
dis <rva> [--len N]          反汇编并标注函数边界/字符串/调用目标
near <rva>                   列附近 ±N 字节的字符串引用
```

## 缓存说明

* `*_cache*.pkl` 是自动生成的索引缓存，**可安全删除**（删了会重建）
* `callgraph.py` 的建库（约 6 秒）性价比最高：先建图再定位，比漫扫快得多
* `memindex.py` 建库 1–3 分钟、内存峰值较高；用完可以删缓存

## 已知坑（脚本层面）

* 缓存 key 必须包含 **DLL 身份**（大小 + mtime），否则分析第二个 DLL 会串用第一个的函数表
* `pe()` 不要做成全局单例，否则同时分析两个 DLL 时会拿到错的节表
* 字节模式搜索**不要用 numpy reshape 的 stride 技巧**（会漏 3/4 的位置）；用逐位置扫描
* 「是不是代码」不要用 `.pdata` 判断（微信有大量无 `.pdata` 的叶子函数/thunk）
