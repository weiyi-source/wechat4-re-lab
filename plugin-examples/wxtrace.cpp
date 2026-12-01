// wxtrace.cpp —— 轻量动态探针：IAT hook 少量 Win32 API，记录调用点的模块+RVA
//
// 目的：找出微信 4.x 内部「剪贴板贴图 / 读图片文件 → 构造图片消息 → 发送」的代码地址。
// 手法：hook kernel32!CreateFileW / user32!GetClipboardData 等少量 API，
//       记录 (返回地址所属模块, RVA, 关键参数)，随后立刻转发给原函数——行为不变。
//
// 构建：build_wxtrace.bat（要求 /guard:cf，微信开着 CFG）
// 注入：loader2.exe --dll wxtrace.dll --pid <Weixin 主进程>
// 日志：C:\Users\wechat\wxtrace.log
//
// 安全边界：
//   * 只在 IAT 上替换少量函数，不碰代码段，不需要 trampoline
//   * 每次调用只做「算 RVA + 追加一行日志 + 转发原函数」
//   * 日志有上限（MAX_LOG 行），达到上限后自动降级为纯转发

#include <windows.h>
#include <intrin.h>
#include <cstdio>
#include <cstring>
#include <cstdarg>

#define MAX_LOG 4000

static HANDLE g_log = INVALID_HANDLE_VALUE;
static CRITICAL_SECTION g_cs;
static volatile LONG g_lines = 0;
static volatile LONG g_in_hook = 0;

static HMODULE g_hWeixin = nullptr;
static HMODULE g_hExe = nullptr;

typedef HANDLE(WINAPI *CreateFileW_t)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES,
                                      DWORD, DWORD, HANDLE);
typedef HANDLE(WINAPI *GetClipboardData_t)(UINT);
typedef HANDLE(WINAPI *SetClipboardData_t)(UINT, HANDLE);

static CreateFileW_t real_CreateFileW = nullptr;
static GetClipboardData_t real_GetClipboardData = nullptr;
static SetClipboardData_t real_SetClipboardData = nullptr;

static void LogLine(const char *fmt, ...)
{
    if (g_log == INVALID_HANDLE_VALUE)
        return;
    if (InterlockedIncrement(&g_lines) > MAX_LOG)
        return;
    char buf[1024];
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

// 返回 (模块名, RVA) 字符串；RVA 以所在模块为基准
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

static void log_clipboard_wide(HANDLE hData)
{
    if (!hData)
        return;
    SIZE_T sz = GlobalSize(hData);
    if (sz < 2 || sz > 4096)
        return;
    void *p = GlobalLock(hData);
    if (!p)
        return;
    wchar_t wbuf[2048] = {0};
    SIZE_T copy = sz > sizeof(wbuf) - 2 ? sizeof(wbuf) - 2 : sz;
    memcpy(wbuf, p, copy);
    GlobalUnlock(hData);
    char a[2200] = {0};
    WideCharToMultiByte(CP_UTF8, 0, wbuf, -1, a, sizeof(a) - 1, nullptr, nullptr);
    LogLine("  clip_text=%s", a);
}

static HANDLE WINAPI Hook_CreateFileW(LPCWSTR lpFileName, DWORD dwDesiredAccess,
                                      DWORD dwShareMode, LPSECURITY_ATTRIBUTES sa,
                                      DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes,
                                      HANDLE hTemplateFile)
{
    if (InterlockedCompareExchange(&g_in_hook, 1, 0) == 0)
    {
        __try
        {
            char where[192];
            DescribeAddr(_ReturnAddress(), where, sizeof(where));
            char pathA[1024] = {0};
            if (lpFileName)
                WideCharToMultiByte(CP_UTF8, 0, lpFileName, -1, pathA, sizeof(pathA) - 1,
                                    nullptr, nullptr);
            LogLine("CreateFileW %s arg1=%p path=%s", where, (void *)lpFileName, pathA);
        }
        __finally
        {
            InterlockedExchange(&g_in_hook, 0);
        }
    }
    return real_CreateFileW(lpFileName, dwDesiredAccess, dwShareMode, sa,
                            dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
}

static HANDLE WINAPI Hook_GetClipboardData(UINT uFormat)
{
    HANDLE h = real_GetClipboardData(uFormat);
    if (InterlockedCompareExchange(&g_in_hook, 1, 0) == 0)
    {
        __try
        {
            char where[192];
            DescribeAddr(_ReturnAddress(), where, sizeof(where));
            LogLine("GetClipboardData %s fmt=%u handle=%p", where, uFormat, h);
            if (uFormat == CF_UNICODETEXT)
                log_clipboard_wide(h);
        }
        __finally
        {
            InterlockedExchange(&g_in_hook, 0);
        }
    }
    return h;
}

static HANDLE WINAPI Hook_SetClipboardData(UINT uFormat, HANDLE hMem)
{
    if (InterlockedCompareExchange(&g_in_hook, 1, 0) == 0)
    {
        __try
        {
            char where[192];
            DescribeAddr(_ReturnAddress(), where, sizeof(where));
            LogLine("SetClipboardData %s fmt=%u size=%llu", where, uFormat,
                    (unsigned long long)GlobalSize(hMem));
        }
        __finally
        {
            InterlockedExchange(&g_in_hook, 0);
        }
    }
    return real_SetClipboardData(uFormat, hMem);
}

// 在指定模块的 IAT 里替换 funcName -> hook
static bool HookIat(HMODULE mod, const char *dllName, const char *funcName, void *hook,
                    void **realOut)
{
    if (!mod)
        return false;
    BYTE *base = (BYTE *)mod;
    auto *dos = (IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return false;
    auto *nt = (IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return false;
    auto &dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!dir.VirtualAddress || !dir.Size)
        return false;
    auto *imp = (IMAGE_IMPORT_DESCRIPTOR *)(base + dir.VirtualAddress);
    for (; imp->Name; ++imp)
    {
        const char *name = (const char *)(base + imp->Name);
        if (_stricmp(name, dllName) != 0)
            continue;
        auto *thunk = (IMAGE_THUNK_DATA *)(base + imp->FirstThunk);
        auto *orig = imp->OriginalFirstThunk
                         ? (IMAGE_THUNK_DATA *)(base + imp->OriginalFirstThunk)
                         : nullptr;
        for (; thunk->u1.Function; ++thunk, orig ? (void)(orig = orig + 1) : (void)0)
        {
            if (!orig || IMAGE_SNAP_BY_ORDINAL(orig->u1.Ordinal))
                continue;
            auto *ibn = (IMAGE_IMPORT_BY_NAME *)(base + orig->u1.AddressOfData);
            if (strcmp((const char *)ibn->Name, funcName) != 0)
                continue;
            DWORD oldProt = 0;
            if (!VirtualProtect(&thunk->u1.Function, sizeof(void *), PAGE_READWRITE, &oldProt))
                return false;
            if (realOut)
                *realOut = (void *)thunk->u1.Function;
            thunk->u1.Function = (ULONGLONG)hook;
            VirtualProtect(&thunk->u1.Function, sizeof(void *), oldProt, &oldProt);
            LogLine("HOOK %s!%s ok", dllName, funcName);
            return true;
        }
    }
    LogLine("HOOK %s!%s NOT FOUND", dllName, funcName);
    return false;
}

static DWORD WINAPI InitThread(LPVOID)
{
    InitializeCriticalSection(&g_cs);
    g_hWeixin = GetModuleHandleW(L"Weixin.dll");
    g_hExe = GetModuleHandleW(nullptr);

    char logPath[MAX_PATH] = {0};
    ExpandEnvironmentStringsA("%USERPROFILE%\\wxtrace.log", logPath, MAX_PATH);
    g_log = CreateFileA(logPath, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                        nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);

    char exeName[MAX_PATH] = {0};
    GetModuleFileNameA(nullptr, exeName, MAX_PATH);
    LogLine("=== wxtrace attach pid=%lu exe=%s weixin=%p ===", GetCurrentProcessId(), exeName,
            (void *)g_hWeixin);

    // 主 exe 的 IAT（Qt UI 层）
    HookIat(g_hExe, "kernel32.dll", "CreateFileW", (void *)Hook_CreateFileW,
            (void **)&real_CreateFileW);
    HookIat(g_hExe, "user32.dll", "GetClipboardData", (void *)Hook_GetClipboardData,
            (void **)&real_GetClipboardData);
    HookIat(g_hExe, "user32.dll", "SetClipboardData", (void *)Hook_SetClipboardData,
            (void **)&real_SetClipboardData);

    // Weixin.dll 的 IAT（业务逻辑层）
    if (g_hWeixin)
    {
        void *tmp = nullptr;
        if (!real_CreateFileW)
            HookIat(g_hWeixin, "kernel32.dll", "CreateFileW", (void *)Hook_CreateFileW, &tmp);
        if (!real_GetClipboardData)
            HookIat(g_hWeixin, "user32.dll", "GetClipboardData", (void *)Hook_GetClipboardData,
                    &tmp);
        if (!real_SetClipboardData)
            HookIat(g_hWeixin, "user32.dll", "SetClipboardData", (void *)Hook_SetClipboardData,
                    &tmp);
    }

    LogLine("=== wxtrace ready ===");
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH)
    {
        DisableThreadLibraryCalls(hinst);
        // 不在 loader lock 里做重活
        HANDLE th = CreateThread(nullptr, 0, InitThread, nullptr, 0, nullptr);
        if (th)
            CloseHandle(th);
    }
    return TRUE;
}
