// wxtrace7.cpp —— 粘贴链路入口 hook + 「重放调用」实验
//
// 目标（4.2.0.53 RVA，来自 wxtrace6 的调用栈）：
//   0x5FE11F0 (0x7D)    ← 粘贴事件最上层入口（疑似 UI → 粘贴处理）
//   0x5FE0D70 (0x2F)    ← 其直接调用者
//   0x5FDCDE0 (0x4BD)   ← 读 temp\InputTemp\<uuid>.png
//   0xF5A960  (0xF2)    ← UI 事件层
//   0xE340E0  (0xE9)    ← 读图包装
//
// 实验：抓 0x5FE11F0 的真实参数；若 %USERPROFILE%\_wxreplay 文件出现，
//       就用捕获的参数**再调一次**原函数（trampoline）→ 看能否仅凭本次调用
//       把剪贴板里新图挂到输入框（= 无需键盘 Ctrl+V 的「原生粘贴」）。
//
// 构建：build_wxtrace7.bat（/guard:cf）
// 日志：%USERPROFILE%\wxtrace7.log

#include <windows.h>
#include <intrin.h>
#include <cstdio>
#include <cstring>
#include <cstdarg>

static HANDLE g_log = INVALID_HANDLE_VALUE;
static CRITICAL_SECTION g_cs;
static volatile LONG g_lines = 0;
static volatile LONG g_in_hook = 0;
static volatile LONG g_have = 0;

static void *g_last_a = nullptr;
static void *g_last_b = nullptr;
static void *g_last_c = nullptr;
static void *g_last_d = nullptr;
static volatile LONG g_last_kind = 0;   // 1=0x5FE11F0, 2=0xF5A960

static void LogLine(const char *fmt, ...)
{
    if (g_log == INVALID_HANDLE_VALUE)
        return;
    if (InterlockedIncrement(&g_lines) > 600)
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
static gen_t g_tramp_pasteEntry = nullptr;
static gen_t g_tramp_5FE0D70 = nullptr;
static gen_t g_tramp_5FDCDE0 = nullptr;
static gen_t g_tramp_F5A960 = nullptr;
static gen_t g_tramp_E340E0 = nullptr;

#define DECL_LOGONLY(name)                                                        \
    static gen_t g_tramp_##name = nullptr;                                        \
    static void *__fastcall Hook_##name(void *a, void *b, void *c, void *d)       \
    {                                                                             \
        if (InterlockedCompareExchange(&g_in_hook, 1, 0) == 0)                     \
        {                                                                         \
            __try                                                                 \
            {                                                                     \
                LogLine("HIT %s a=%p b=%p c=%p d=%p", #name, a, b, c, d);          \
                LogBacktrace("  " #name);                                         \
            }                                                                     \
            __finally                                                             \
            {                                                                     \
                InterlockedExchange(&g_in_hook, 0);                               \
            }                                                                     \
        }                                                                         \
        return g_tramp_##name(a, b, c, d);                                        \
    }

DECL_LOGONLY(f5FE0D70)
DECL_LOGONLY(f5FDCDE0)
DECL_LOGONLY(fE340E0)

// 专门给 0xF5A960（实测 Ctrl+V 会命中的 UI 粘贴入口）的 hook：记录参数用于重放
static void *__fastcall Hook_fF5A960(void *a, void *b, void *c, void *d)
{
    if (InterlockedCompareExchange(&g_in_hook, 1, 0) == 0)
    {
        __try
        {
            g_last_a = a;
            g_last_b = b;
            g_last_c = c;
            g_last_d = d;
            InterlockedExchange(&g_last_kind, 2);
            InterlockedExchange(&g_have, 1);
            LogBacktrace("  fF5A960");
        }
        __finally
        {
            InterlockedExchange(&g_in_hook, 0);
        }
    }
    return g_tramp_F5A960(a, b, c, d);
}

// 专门给 0x5FE11F0 的 hook：额外记录参数用于重放
static void *__fastcall Hook_entry5FE11F0(void *a, void *b, void *c, void *d)
{
    if (InterlockedCompareExchange(&g_in_hook, 1, 0) == 0)
    {
        __try
        {
            g_last_a = a;
            g_last_b = b;
            g_last_c = c;
            g_last_d = d;
            InterlockedExchange(&g_last_kind, 1);
            InterlockedExchange(&g_have, 1);
            LogLine("HIT entry5FE11F0 a=%p b=%p c=%p d=%p", a, b, c, d);
            LogBacktrace("  entry5FE11F0");
        }
        __finally
        {
            InterlockedExchange(&g_in_hook, 0);
        }
    }
    return g_tramp_pasteEntry(a, b, c, d);
}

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
    for (size_t i = 12; i < copyLen; ++i)
        target[i] = 0x90;
    VirtualProtect(target, copyLen, oldProt, &oldProt);
    FlushInstructionCache(GetCurrentProcess(), target, copyLen);
    return true;
}

// 看门狗线程：轮询 %USERPROFILE%\_wxreplay，出现就重放一次
static DWORD WINAPI ReplayThread(LPVOID)
{
    char flagPath[MAX_PATH] = {0};
    ExpandEnvironmentStringsA("%USERPROFILE%\\_wxreplay", flagPath, MAX_PATH);
    LogLine("replay thread started, flag=%s g_have=%ld", flagPath, g_have);
    for (;;)
    {
        Sleep(300);
        if (!g_have)
            continue;
        if (GetFileAttributesA(flagPath) == INVALID_FILE_ATTRIBUTES)
            continue;
        DeleteFileA(flagPath);
        LONG kind = g_last_kind;
        LogLine("REPLAY kind=%ld a=%p b=%p c=%p d=%p", kind, g_last_a, g_last_b,
                g_last_c, g_last_d);
        __try
        {
            void *r = nullptr;
            if (kind == 2 && g_tramp_F5A960)
                r = g_tramp_F5A960(g_last_a, g_last_b, g_last_c, g_last_d);
            else if (g_tramp_pasteEntry)
                r = g_tramp_pasteEntry(g_last_a, g_last_b, g_last_c, g_last_d);
            LogLine("REPLAY returned %p", r);
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            LogLine("REPLAY EXCEPTION code=0x%X", GetExceptionCode());
        }
    }
    return 0;
}

static DWORD WINAPI InitThread(LPVOID)
{
    InitializeCriticalSection(&g_cs);
    char logPath[MAX_PATH] = {0};
    ExpandEnvironmentStringsA("%USERPROFILE%\\wxtrace7.log", logPath, MAX_PATH);
    g_log = CreateFileA(logPath, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                        nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    HMODULE wx = GetModuleHandleW(L"Weixin.dll");
    LogLine("=== wxtrace7 attach pid=%lu weixin=%p ===", GetCurrentProcessId(), (void *)wx);
    if (!wx)
        return 0;
    BYTE *base = (BYTE *)wx;
    int ok = 0;
    ok += InstallHook(base + 0x5FE11F0, (void *)Hook_entry5FE11F0, 12, (void **)&g_tramp_pasteEntry);
    ok += InstallHook(base + 0x5FE0D70, (void *)Hook_f5FE0D70, 12, (void **)&g_tramp_5FE0D70);
    ok += InstallHook(base + 0x5FDCDE0, (void *)Hook_f5FDCDE0, 12, (void **)&g_tramp_5FDCDE0);
    ok += InstallHook(base + 0xF5A960, (void *)Hook_fF5A960, 12, (void **)&g_tramp_F5A960);
    ok += InstallHook(base + 0xE340E0, (void *)Hook_fE340E0, 13, (void **)&g_tramp_E340E0);
    LogLine("hooks installed: %d/5", ok);
    HANDLE th = CreateThread(nullptr, 0, ReplayThread, nullptr, 0, nullptr);
    if (th)
        CloseHandle(th);
    LogLine("=== wxtrace7 ready (replay watcher on) ===");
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
