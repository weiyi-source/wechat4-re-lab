# plugin-examples · 补充

## wxtrace3.cpp — delay-IAT **数据槽 hook** + 调用栈回溯

适用于「静态链接库 + 延迟导入（delay import）」的目标（微信 4.x 的 Qt 就是这种）。

原理：
1. 延迟导入的每个函数在 .data 有一个 **IAT 槽**（本机 OleGetClipboard = 0xBB6A000），
   槽里存的是 delay-load thunk 的地址
2. 把槽改成我们的函数（只改数据、**不改代码段**，不需要 trampoline）
3. 我们的函数里 RtlCaptureStackBackTrace 记录完整调用栈（模块+RVA），
   然后调用原 thunk 继续（delay-load helper 会正常解析并调用真正的 API）

已实测：注入后微信稳定；能拿到文本/图片粘贴的完整调用链（见 docs/08-*）。

构建：uild_wxtrace3.bat（MSVC x64，/guard:cf）
日志：%USERPROFILE%\wxtrace3.log

> 注意：本示例写死了 4.2.0.53 的槽 RVA（SLOT_GET / SLOT_SET / SLOT_FLUSH），
> 换版本必须重新解析 delay-import 表（	ools/delay_imports.py）。
