// wxtrace3.cpp —— 剪贴板数据槽 hook 探针
//
// 背景（静态已确认）：
//   微信 4.x 的 UI 是**静态链接的 Qt**；剪贴板走 OLE：
//     Weixin.dll 的 delay-import 槽（RVA 0xBB6A000=OleGetClipboard / 0xBB6A018=OleSetClipboard）
//     槽里存的是 delay-load thunk 的 VA；调用方用 `call qword ptr [slot]` 间接调用。
//   静态找调用点只能找到 wrapper（0x25E2530 / 0x25E3260），上一级是 Qt 虚调用，静态断链。
//
// 本探针：
//   * 只**改写 .data 里的 delay-IAT 槽**（不动代码段，无需 trampoline）
//   * 槽被调用时：用 RtlCaptureStackBackTrace 记录**完整调用栈**（模块+RVA）
//   * 然后转发给原 thunk（delay-load helper 会正常解析并调用真正的 OLE 函数）
//
// 构建：build_wxtrace3.bat（必须 /guard:cf）
// 日志：%USERPROFILE%\wxtrace3.log

#include <windows.h>
#include <intrin.h>
#include <cstdio>
#include <cstring>
#include <cstdarg>

typedef HRESULT(WINAPI *OleGetClipboard_t)(void **ppDataObject);
typedef HRESULT(WINAPI *OleSetClipboard_t)(void *pDataObject);
typedef HRESULT(WINAPI *OleFlushClipboard_t)(void);

static HANDLE g_log = INVALID_HANDLE_VALUE;
static CRITICAL_SECTION g_cs;
static volatile LONG g_in_hook = 0;
static volatile LONG g_lines = 0;
static volatile LONG g_done = 0;

static void *g_orig_get = nullptr;
static void *g_orig_set = nullptr;
static void *g_orig_flush = nullptr;

#define SLOT_GET 0xBB6A000ULL
#define SLOT_SET 0xBB6A018ULL
#define SLOT_FLUSH 0xBB69FF8ULL

static void LogLine(const char *fmt, ...)
{
    if (g_log == INVALID_HANDLE_VALUE)
        return;
    if (InterlockedIncrement(&g_lines) > 3000)
        return;
    char buf[1600];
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
    void *frames[24] = {0};
    USHORT n = RtlCaptureStackBackTrace(1, 24, frames, nullptr);
    char line[1400] = {0};
    int used = 0;
    used += _snprintf_s(line + used, sizeof(line) - used, _TRUNCATE, "%s stack[%u]:", tag, n);
    for (USHORT i = 0; i < n && used < (int)sizeof(line) - 90; ++i)
    {
        char one[192];
        DescribeAddr(frames[i], one, sizeof(one));
        used += _snprintf_s(line + used, sizeof(line) - used, _TRUNCATE, "\n    #%u %s", i, one);
    }
    LogLine("%s", line);
}

static HRESULT WINAPI Hook_OleGetClipboard(void **ppDataObject)
{
    if (InterlockedCompareExchange(&g_in_hook, 1, 0) == 0)
    {
        __try
        {
            LogBacktrace("OleGetClipboard");
        }
        __finally
        {
            InterlockedExchange(&g_in_hook, 0);
        }
    }
    return ((OleGetClipboard_t)g_orig_get)(ppDataObject);
}

static HRESULT WINAPI Hook_OleSetClipboard(void *pDataObject)
{
    if (InterlockedCompareExchange(&g_in_hook, 1, 0) == 0)
    {
        __try
        {
            LogBacktrace("OleSetClipboard");
        }
        __finally
        {
            InterlockedExchange(&g_in_hook, 0);
        }
    }
    return ((OleSetClipboard_t)g_orig_set)(pDataObject);
}

static HRESULT WINAPI Hook_OleFlushClipboard(void)
{
    if (InterlockedCompareExchange(&g_in_hook, 1, 0) == 0)
    {
        __try
        {
            LogBacktrace("OleFlushClipboard");
        }
        __finally
        {
            InterlockedExchange(&g_in_hook, 0);
        }
    }
    return ((OleFlushClipboard_t)g_orig_flush)();
}

static bool PatchSlot(unsigned long long slotRva, void *hook, void **origOut)
{
    HMODULE wx = GetModuleHandleW(L"Weixin.dll");
    if (!wx)
        return false;
    BYTE *slot = (BYTE *)wx + slotRva;
    DWORD oldProt = 0;
    if (!VirtualProtect(slot, 8, PAGE_READWRITE, &oldProt))
        return false;
    *origOut = *(void **)slot;
    *(void **)slot = hook;
    VirtualProtect(slot, 8, oldProt, &oldProt);
    return true;
}

static DWORD WINAPI InitThread(LPVOID)
{
    InitializeCriticalSection(&g_cs);
    char logPath[MAX_PATH] = {0};
    ExpandEnvironmentStringsA("%USERPROFILE%\\wxtrace3.log", logPath, MAX_PATH);
    g_log = CreateFileA(logPath, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                        nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    LogLine("=== wxtrace3 attach pid=%lu ===", GetCurrentProcessId());

    bool ok1 = PatchSlot(SLOT_GET, (void *)Hook_OleGetClipboard, &g_orig_get);
    bool ok2 = PatchSlot(SLOT_SET, (void *)Hook_OleSetClipboard, &g_orig_set);
    bool ok3 = PatchSlot(SLOT_FLUSH, (void *)Hook_OleFlushClipboard, &g_orig_flush);
    LogLine("patch get=%d(set orig=%p) set=%d(orig=%p) flush=%d(orig=%p)",
            ok1, g_orig_get, ok2, g_orig_set, ok3, g_orig_flush);
    LogLine("=== wxtrace3 ready ===");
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
