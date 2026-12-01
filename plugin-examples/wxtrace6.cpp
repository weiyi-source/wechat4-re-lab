// wxtrace6.cpp —— 多函数入口 hook：抓「按路径挂图」链路的真实调用者
//
// 已验证的关键点（静态 + CreateFileW 动态）：
//   0x618580(rcx = std::wstring* path)  ← 写 business InputTemp 的函数（拿到的就是文件路径）
//   0x619F20(rcx = path)                ← 0x618580 的 14 字节包装（cmp eax,2; setne）
//   0x541730(rcx = path, edx, r8d)      ← 按路径打开文件（内部调 CreateFileW）
//   0x542200(rcx, rdx, r8d)             ← 另一个按路径读文件
//   0xBDA380(rcx, edx)                  ← 粘贴图片落盘（InputTemp\<uuid>.png）
//
// 手法：入口 12~15 字节 inline hook + trampoline（复制原 prologue 后再绝对跳回），
//       转发全部 4 个寄存器参数；日志里尝试把参数解释成 std::wstring 并打印调用栈。
//       只对「像路径的字符串」写日志，避免刷屏。
//
// 构建：build_wxtrace6.bat（/guard:cf 必须）
// 日志：%USERPROFILE%\wxtrace6.log

#include <windows.h>
#include <intrin.h>
#include <cstdio>
#include <cstring>
#include <cstdarg>

static HANDLE g_log = INVALID_HANDLE_VALUE;
static CRITICAL_SECTION g_cs;
static volatile LONG g_lines = 0;
static volatile LONG g_in_hook = 0;
static volatile LONG g_other = 0;

static void LogLine(const char *fmt, ...)
{
    if (g_log == INVALID_HANDLE_VALUE)
        return;
    if (InterlockedIncrement(&g_lines) > 500)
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

// 返回 true 表示成功取出非空 wstring（写入 out）
static bool ReadWString(void *p, char *out, size_t cch)
{
    out[0] = 0;
    if (!p || (ULONG_PTR)p < 0x10000)
        return false;
    __try
    {
        size_t cap = *(size_t *)((BYTE *)p + 0x18);
        size_t size = *(size_t *)((BYTE *)p + 0x10);
        if (cap > 0x1000 || size > 0x1000 || size > cap || size == 0)
            return false;
        const wchar_t *ptr = (cap < 8) ? (const wchar_t *)p : *(const wchar_t **)p;
        wchar_t wbuf[512] = {0};
        size_t copy = size < 500 ? size : 500;
        memcpy(wbuf, ptr, copy * sizeof(wchar_t));
        for (size_t i = 0; i < copy; ++i)
        {
            if (wbuf[i] < 0x20 || wbuf[i] > 0x7E)
            {
                if ((unsigned)wbuf[i] < 0x100)
                    wbuf[i] = L'?';
            }
        }
        WideCharToMultiByte(CP_UTF8, 0, wbuf, -1, out, (int)cch - 1, nullptr, nullptr);
        return true;
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        return false;
    }
}

static void LogBacktrace(const char *tag)
{
    void *frames[16] = {0};
    USHORT n = RtlCaptureStackBackTrace(1, 16, frames, nullptr);
    char line[1400] = {0};
    int used = _snprintf_s(line, sizeof(line), _TRUNCATE, "%s bt:", tag);
    for (USHORT i = 0; i < n && used < (int)sizeof(line) - 80; ++i)
    {
        char one[160];
        DescribeAddr(frames[i], one, sizeof(one));
        used += _snprintf_s(line + used, sizeof(line) - used, _TRUNCATE, " #%u %s", i, one);
    }
    LogLine("%s", line);
}

typedef void *(__fastcall *gen_t)(void *, void *, void *, void *);

#define DECL_HOOK(name, rva)                                                     \
    static gen_t g_tramp_##name = nullptr;                                       \
    static void *__fastcall Hook_##name(void *a, void *b, void *c, void *d)      \
    {                                                                            \
        if (InterlockedCompareExchange(&g_in_hook, 1, 0) == 0)                    \
        {                                                                        \
            __try                                                                \
            {                                                                    \
                char s1[700], s2[700];                                           \
                bool w1 = ReadWString(a, s1, sizeof(s1));                        \
                bool w2 = ReadWString(b, s2, sizeof(s2));                        \
                if (w1 || w2)                                                    \
                {                                                                \
                    LogLine("HIT %s a=%p b=%p c=%p d=%p | w(a)=%s | w(b)=%s",    \
                            #name, a, b, c, d, w1 ? s1 : "-", w2 ? s2 : "-");   \
                    LogBacktrace("  " #name);                                    \
                }                                                                \
                else if (InterlockedIncrement(&g_other) <= 6)                     \
                {                                                                \
                    LogLine("hit %s (no wstring) a=%p b=%p c=%p d=%p", #name,    \
                            a, b, c, d);                                        \
                }                                                                \
            }                                                                    \
            __finally                                                            \
            {                                                                    \
                InterlockedExchange(&g_in_hook, 0);                              \
            }                                                                    \
        }                                                                        \
        return g_tramp_##name(a, b, c, d);                                       \
    }

DECL_HOOK(attach580, 0x618580)
DECL_HOOK(wrap9F20, 0x619F20)
DECL_HOOK(open541730, 0x541730)
DECL_HOOK(read542200, 0x542200)
DECL_HOOK(pasteBDA380, 0xBDA380)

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
        target[12] = 0x90;
    if (copyLen > 13)
        target[13] = 0x90;
    if (copyLen > 14)
        target[14] = 0x90;
    VirtualProtect(target, copyLen, oldProt, &oldProt);
    FlushInstructionCache(GetCurrentProcess(), target, copyLen);
    return true;
}

static DWORD WINAPI InitThread(LPVOID)
{
    InitializeCriticalSection(&g_cs);
    char logPath[MAX_PATH] = {0};
    ExpandEnvironmentStringsA("%USERPROFILE%\\wxtrace6.log", logPath, MAX_PATH);
    g_log = CreateFileA(logPath, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                        nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    HMODULE wx = GetModuleHandleW(L"Weixin.dll");
    LogLine("=== wxtrace6 attach pid=%lu weixin=%p ===", GetCurrentProcessId(), (void *)wx);
    if (!wx)
        return 0;
    BYTE *base = (BYTE *)wx;
    int ok = 0;
    ok += InstallHook(base + 0x618580, (void *)Hook_attach580, 13, (void **)&g_tramp_attach580);
    ok += InstallHook(base + 0x619F20, (void *)Hook_wrap9F20, 12, (void **)&g_tramp_wrap9F20);
    ok += InstallHook(base + 0x541730, (void *)Hook_open541730, 13, (void **)&g_tramp_open541730);
    ok += InstallHook(base + 0x542200, (void *)Hook_read542200, 13, (void **)&g_tramp_read542200);
    ok += InstallHook(base + 0xBDA380, (void *)Hook_pasteBDA380, 15, (void **)&g_tramp_pasteBDA380);
    LogLine("hooks installed: %d/5", ok);
    LogLine("=== wxtrace6 ready ===");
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
