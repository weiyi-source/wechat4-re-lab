// wxtrace9.cpp —— 「多参数入口 hook」正确做法：机器码 stub 保存全部寄存器 + 栈参数
//
// 背景（教训）：R156 用 C++ 转发 hook 0x5FE11F0 等函数时，只转发 4 个寄存器参数，
//   若原函数还有第 5+ 个参数（在栈上）就会丢参 → 微信崩溃。
//
// 本探针用**运行时生成的机器码 stub**：
//   1) 保存 rax/rcx/rdx/r8/r9/r10/r11 到栈上局部区
//   2) 调 logger(regs_ptr, orig_rsp)（orig_rsp 指向返回地址，栈参数在 orig_rsp+0x28…）
//   3) 恢复寄存器
//   4) 执行被覆盖的原 prologue 字节
//   5) 绝对跳到 entry+copyLen
//
// 目标：0x6181B0（0x2DC）—— 附件内容对象构造器，签名疑似 7 参数：
//   (out, ?, type(u8), ?(u32), std::wstring* path, count(u32), ?(u32))
//
// 构建：build_wxtrace9.bat（/guard:cf）
// 日志：%USERPROFILE%\wxtrace9.log

#include <windows.h>
#include <cstdio>
#include <cstring>
#include <cstdarg>
#include <initializer_list>

static HANDLE g_log = INVALID_HANDLE_VALUE;
static CRITICAL_SECTION g_cs;
static volatile LONG g_lines = 0;

static void LogLine(const char *fmt, ...)
{
    if (g_log == INVALID_HANDLE_VALUE)
        return;
    if (InterlockedIncrement(&g_lines) > 800)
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
        WideCharToMultiByte(CP_UTF8, 0, wbuf, -1, out, (int)cch - 1, nullptr, nullptr);
        return true;
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        return false;
    }
}

// logger(regs_ptr, orig_rsp)：regs = {rcx,rdx,r8,r9,rax,r10,r11}
extern "C" void __fastcall LogArgs(void *regs, void *orig_rsp)
{
    if (InterlockedCompareExchange(&g_lines, g_lines, g_lines) < 0)
        return;
    void **r = (void **)regs;
    void **stk = (void **)orig_rsp;
    char rva[192];
    DescribeAddr(stk ? stk[0] : nullptr, rva, sizeof(rva));   // 返回地址 = 调用者
    char w[900];
    bool has = ReadWString(r[0], w, sizeof(w));   // a1 也可能是 out 对象，先试
    char w2[900] = "";
    bool has2 = ReadWString(r[4], w2, sizeof(w2));   // 第 5 参 = 路径
    LogLine("HIT 0x6181B0 caller=%s a1=%p a2=%p a3=%p a4=%p a5=%p a6=%p a7=%p",
            rva, r[0], r[1], r[2], r[3],
            stk ? stk[5] : nullptr, stk ? stk[6] : nullptr, stk ? stk[7] : nullptr);
    if (has)
        LogLine("   wstring(a1)=%s", w);
    if (has2)
        LogLine("   wstring(a5)=%s", w2);
}

// 运行时生成 stub：保存寄存器 → 调 logger → 恢复 → 执行原 prologue → jmp entry+copyLen
static void *BuildStub(BYTE *entry, size_t copyLen, void *logger, void *entryContinue)
{
    BYTE *mem = (BYTE *)VirtualAlloc(nullptr, 256, MEM_COMMIT | MEM_RESERVE,
                                     PAGE_EXECUTE_READWRITE);
    if (!mem)
        return nullptr;
    BYTE *p = mem;
    auto emit = [&](std::initializer_list<BYTE> bytes) {
        for (BYTE b : bytes)
            *p++ = b;
    };
    auto emit64 = [&](unsigned long long v) {
        memcpy(p, &v, 8);
        p += 8;
    };
    // sub rsp, 0x68
    emit({0x48, 0x81, 0xEC, 0x68, 0x00, 0x00, 0x00});
    // 保存 rcx,rdx,r8,r9,rax,r10,r11 到 [rsp+0..0x30]
    emit({0x48, 0x89, 0x0C, 0x24});             // mov [rsp], rcx
    emit({0x48, 0x89, 0x54, 0x24, 0x08});       // mov [rsp+8], rdx
    emit({0x4C, 0x89, 0x44, 0x24, 0x10});       // mov [rsp+0x10], r8
    emit({0x4C, 0x89, 0x4C, 0x24, 0x18});       // mov [rsp+0x18], r9
    emit({0x48, 0x89, 0x44, 0x24, 0x20});       // mov [rsp+0x20], rax
    emit({0x4C, 0x89, 0x54, 0x24, 0x28});       // mov [rsp+0x28], r10
    emit({0x4C, 0x89, 0x5C, 0x24, 0x30});       // mov [rsp+0x30], r11
    // lea rcx,[rsp] ; lea rdx,[rsp+0x68] (原 rsp，指向返回地址)
    emit({0x48, 0x8D, 0x0C, 0x24});
    emit({0x48, 0x8D, 0x54, 0x24, 0x68});
    // mov rax, logger ; call rax
    emit({0x48, 0xB8});
    emit64((unsigned long long)logger);
    emit({0xFF, 0xD0});
    // add rsp,0x68
    emit({0x48, 0x81, 0xC4, 0x68, 0x00, 0x00, 0x00});
    // 执行原 prologue 字节
    memcpy(p, entry, copyLen);
    p += copyLen;
    // mov rax, entryContinue ; jmp rax
    emit({0x48, 0xB8});
    emit64((unsigned long long)entryContinue);
    emit({0xFF, 0xE0});
    FlushInstructionCache(GetCurrentProcess(), mem, 256);
    return mem;
}

static DWORD WINAPI InitThread(LPVOID)
{
    InitializeCriticalSection(&g_cs);
    char logPath[MAX_PATH] = {0};
    ExpandEnvironmentStringsA("%USERPROFILE%\\wxtrace9.log", logPath, MAX_PATH);
    g_log = CreateFileA(logPath, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                        nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    HMODULE wx = GetModuleHandleW(L"Weixin.dll");
    LogLine("=== wxtrace9 attach pid=%lu weixin=%p ===", GetCurrentProcessId(), (void *)wx);
    if (!wx)
        return 0;
    BYTE *entry = (BYTE *)wx + 0x6181B0;
    const size_t copyLen = 13;   // 55 41 56 56 57 53 48 81 EC 80 01 00 00
    void *stub = BuildStub(entry, copyLen, (void *)LogArgs, entry + copyLen);
    if (!stub)
    {
        LogLine("stub alloc failed");
        return 0;
    }
    DWORD oldProt = 0;
    if (!VirtualProtect(entry, copyLen, PAGE_EXECUTE_READWRITE, &oldProt))
    {
        LogLine("VirtualProtect failed");
        return 0;
    }
    // jmp stub（12 字节 + NOP）
    entry[0] = 0x48;
    entry[1] = 0xB8;
    *(unsigned long long *)(entry + 2) = (unsigned long long)stub;
    entry[10] = 0xFF;
    entry[11] = 0xE0;
    entry[12] = 0x90;
    VirtualProtect(entry, copyLen, oldProt, &oldProt);
    FlushInstructionCache(GetCurrentProcess(), entry, copyLen);
    LogLine("hook 0x6181B0 installed, stub=%p", stub);
    LogLine("=== wxtrace9 ready ===");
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
