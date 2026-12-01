// wxtrace5.cpp —— 入口 inline hook 探针：抓「按路径挂图」候选函数的真实参数 + 调用栈
//
// 目标（4.2.0.53 RVA）：
//   0x6181B0  size 0x2DC  疑似「构造图片/文件内容对象」
//            反汇编推断签名：out(rcx), ?(rdx), type(r8b), ?(r9d),
//                            arg5=[rsp+0x28](疑似 std::wstring* 路径),
//                            arg6=[rsp+0x30](个数，常为 1), arg7=[rsp+0x38]
//   0x46E8910 size 0x71B  其中 +0xBC 调用 0x6181B0（真实挂图路径可能从这里来）
//
// 手法：入口处写 12 字节 `mov rax, hook; jmp rax`，trampoline 里复制被覆盖的
//       前 N 字节（这几个函数头部都是 push/sub，无 RIP-relative，安全）再绝对跳回。
//
// 构建：build_wxtrace5.bat（/guard:cf 必须）
// 日志：%USERPROFILE%\wxtrace5.log

#include <windows.h>
#include <intrin.h>
#include <cstdio>
#include <cstring>
#include <cstdarg>

#define RVA_ATTACH 0x6181B0
#define RVA_CALLER 0x46E8910
#define COPY_LEN 13          // 0x6181B0: push rbp/r14/rsi/rdi/rbx(6) + sub rsp,0x180(7) = 13
#define COPY_LEN2 12         // 0x46E8910: 8 个 push = 12 字节，正好指令边界

static HANDLE g_log = INVALID_HANDLE_VALUE;
static CRITICAL_SECTION g_cs;
static volatile LONG g_lines = 0;
static volatile LONG g_in_hook = 0;

static void LogLine(const char *fmt, ...)
{
    if (g_log == INVALID_HANDLE_VALUE)
        return;
    if (InterlockedIncrement(&g_lines) > 400)
        return;
    char buf[1800];
    va_list ap;
    va_start(ap, fmt);
    int n = _vsnprintf_s(buf, sizeof(buf), _TRUNCATE, fmt, ap);
    va_end(ap);
    if (n <= 0)
        return;
    buf[n++] = '\n';
    EnterCriticalSection(&g_cs);
    DWORD wrote = 0;
    WriteFile(g_log, buf, (DWORD)n, &wrote, nullptr);
    LeaveCriticalSection(&g_cs);
}

static void DescribeAddr(void *addr, char *out, size_t cch)
{
    HMODULE mod = nullptr;
    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                               GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCWSTR)addr, &mod) &&
        mod)
    {
        wchar_t wname[MAX_PATH] = {0};
        GetModuleFileNameW(mod, wname, MAX_PATH);
        const wchar_t *base = wcsrchr(wname, L'\\');
        base = base ? base + 1 : wname;
        unsigned long long rva = (unsigned long long)((BYTE *)addr - (BYTE *)mod);
        char nameA[128] = {0};
        WideCharToMultiByte(CP_ACP, 0, base, -1, nameA, sizeof(nameA) - 1, nullptr, nullptr);
        _snprintf_s(out, cch, _TRUNCATE, "%s+0x%llX", nameA, rva);
    }
    else
    {
        _snprintf_s(out, cch, _TRUNCATE, "unknown:0x%p", addr);
    }
}

static void LogBacktrace(const char *tag)
{
    void *frames[20] = {0};
    USHORT n = RtlCaptureStackBackTrace(1, 20, frames, nullptr);
    char line[1500] = {0};
    int used = _snprintf_s(line, sizeof(line), _TRUNCATE, "%s stack[%u]:", tag, n);
    for (USHORT i = 0; i < n && used < (int)sizeof(line) - 80; ++i)
    {
        char one[160];
        DescribeAddr(frames[i], one, sizeof(one));
        used += _snprintf_s(line + used, sizeof(line) - used, _TRUNCATE, " #%u %s", i, one);
    }
    LogLine("%s", line);
}

// 尝试把指针当 std::wstring 解出来（MSVC：buf@0, size@0x10, cap@0x18）
static void TryLogWString(void *p, const char *tag)
{
    __try
    {
        if (!p || (ULONG_PTR)p < 0x10000)
            return;
        size_t cap = *(size_t *)((BYTE *)p + 0x18);
        size_t size = *(size_t *)((BYTE *)p + 0x10);
        if (cap > 0x1000 || size > 0x1000 || size > cap)
        {
            LogLine("  %s: p=%p not-wstring (cap=0x%llX size=0x%llX)", tag, p,
                    (unsigned long long)cap, (unsigned long long)size);
            return;
        }
        const wchar_t *ptr = (cap < 8) ? (const wchar_t *)p : *(const wchar_t **)p;
        wchar_t wbuf[512] = {0};
        size_t copy = size < 500 ? size : 500;
        memcpy(wbuf, ptr, copy * sizeof(wchar_t));
        char a[1600] = {0};
        WideCharToMultiByte(CP_UTF8, 0, wbuf, -1, a, sizeof(a) - 1, nullptr, nullptr);
        LogLine("  %s: p=%p cap=0x%llX size=0x%llX str=%s", tag, p,
                (unsigned long long)cap, (unsigned long long)size, a);
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        LogLine("  %s: p=%p READ_FAULT", tag, p);
    }
}

typedef void *(__fastcall *fn6181B0_t)(void *, void *, unsigned char, unsigned int,
                                       void *, unsigned int, unsigned int);
typedef void *(__fastcall *fn46E8910_t)(void *, void *, void *, void *);

static fn6181B0_t g_tramp6181B0 = nullptr;
static fn46E8910_t g_tramp46E8910 = nullptr;

static void *__fastcall Hook6181B0(void *a1, void *a2, unsigned char a3, unsigned int a4,
                                   void *a5, unsigned int a6, unsigned int a7)
{
    if (InterlockedCompareExchange(&g_in_hook, 1, 0) == 0)
    {
        __try
        {
            LogLine("HIT 0x6181B0 a1=%p a2=%p a3=%u a4=%u a5=%p a6=%u a7=%u",
                    a1, a2, (unsigned)a3, a4, a5, a6, a7);
            TryLogWString(a5, "arg5");
            if (a1)
                TryLogWString((void *)((BYTE *)a1 + 0x10), "out+0x10");
            LogBacktrace("  6181B0");
        }
        __finally
        {
            InterlockedExchange(&g_in_hook, 0);
        }
    }
    return g_tramp6181B0(a1, a2, a3, a4, a5, a6, a7);
}

static void *__fastcall Hook46E8910(void *a1, void *a2, void *a3, void *a4)
{
    if (InterlockedCompareExchange(&g_in_hook, 1, 0) == 0)
    {
        __try
        {
            LogLine("HIT 0x46E8910 a1=%p a2=%p a3=%p a4=%p", a1, a2, a3, a4);
            LogBacktrace("  46E8910");
        }
        __finally
        {
            InterlockedExchange(&g_in_hook, 0);
        }
    }
    return g_tramp46E8910(a1, a2, a3, a4);
}

// 建 trampoline：复制前 copyLen 字节 + 绝对跳回 target+copyLen
static void *BuildTrampoline(BYTE *target, size_t copyLen)
{
    BYTE *mem = (BYTE *)VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE,
                                     PAGE_EXECUTE_READWRITE);
    if (!mem)
        return nullptr;
    memcpy(mem, target, copyLen);
    BYTE *p = mem + copyLen;
    *p++ = 0x48;
    *p++ = 0xB8;
    *(unsigned long long *)p = (unsigned long long)(target + copyLen);
    p += 8;
    *p++ = 0xFF;
    *p++ = 0xE0;
    FlushInstructionCache(GetCurrentProcess(), mem, 64);
    return mem;
}

static bool InstallHook(BYTE *target, void *hook, size_t copyLen, void **trampOut)
{
    void *tramp = BuildTrampoline(target, copyLen);
    if (!tramp)
        return false;
    *trampOut = tramp;
    DWORD oldProt = 0;
    if (!VirtualProtect(target, copyLen, PAGE_EXECUTE_READWRITE, &oldProt))
        return false;
    target[0] = 0x48;
    target[1] = 0xB8;
    *(unsigned long long *)(target + 2) = (unsigned long long)hook;
    target[10] = 0xFF;
    target[11] = 0xE0;
    if (copyLen > 12)
        target[12] = 0x90;   // NOP 填充，保持指令边界完整
    VirtualProtect(target, copyLen, oldProt, &oldProt);
    FlushInstructionCache(GetCurrentProcess(), target, copyLen);
    return true;
}

static DWORD WINAPI InitThread(LPVOID)
{
    InitializeCriticalSection(&g_cs);
    char logPath[MAX_PATH] = {0};
    ExpandEnvironmentStringsA("%USERPROFILE%\\wxtrace5.log", logPath, MAX_PATH);
    g_log = CreateFileA(logPath, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                        nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    HMODULE wx = GetModuleHandleW(L"Weixin.dll");
    LogLine("=== wxtrace5 attach pid=%lu weixin=%p ===", GetCurrentProcessId(), (void *)wx);
    if (!wx)
    {
        LogLine("no Weixin.dll");
        return 0;
    }
    BYTE *base = (BYTE *)wx;
    bool ok1 = InstallHook(base + RVA_ATTACH, (void *)Hook6181B0, COPY_LEN,
                           (void **)&g_tramp6181B0);
    bool ok2 = InstallHook(base + RVA_CALLER, (void *)Hook46E8910, COPY_LEN2,
                           (void **)&g_tramp46E8910);
    LogLine("install attach=%d tramp=%p | caller=%d tramp=%p", ok1, g_tramp6181B0,
            ok2, g_tramp46E8910);
    LogLine("=== wxtrace5 ready ===");
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH)
    {
        DisableThreadLibraryCalls(hinst);
        HANDLE th = CreateThread(nullptr, 0, InitThread, nullptr, 0, nullptr);
        if (th)
            CloseHandle(th);
    }
    return TRUE;
}
