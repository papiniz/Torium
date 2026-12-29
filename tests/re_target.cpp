#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winternl.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

// Minimal RE test binary: resolves NT APIs dynamically without static ntdll imports
// and invokes an NT query from a dynamically allocated RWX region.
int main() {
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) return 1;

    using PFN_NtAllocateVirtualMemory = NTSTATUS(NTAPI*)(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG);
    using PFN_NtProtectVirtualMemory  = NTSTATUS(NTAPI*)(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG);
    using PFN_NtFreeVirtualMemory     = NTSTATUS(NTAPI*)(HANDLE, PVOID*, PSIZE_T, ULONG);
    using PFN_NtQueryInformationProcess = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    using PFN_NtCreateFile = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
                                              PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
    using PFN_NtWriteFile = NTSTATUS(NTAPI*)(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK,
                                             PVOID, ULONG, PLARGE_INTEGER, PULONG);
    using PFN_NtClose = NTSTATUS(NTAPI*)(HANDLE);
    using PFN_RtlInitUnicodeString = VOID(NTAPI*)(PUNICODE_STRING, PCWSTR);

    auto pNtAlloc   = reinterpret_cast<PFN_NtAllocateVirtualMemory>(GetProcAddress(hNtdll, "NtAllocateVirtualMemory"));
    auto pNtProtect = reinterpret_cast<PFN_NtProtectVirtualMemory>(GetProcAddress(hNtdll, "NtProtectVirtualMemory"));
    auto pNtFree    = reinterpret_cast<PFN_NtFreeVirtualMemory>(GetProcAddress(hNtdll, "NtFreeVirtualMemory"));
    auto pNtQuery   = reinterpret_cast<PFN_NtQueryInformationProcess>(GetProcAddress(hNtdll, "NtQueryInformationProcess"));
    auto pNtCreate  = reinterpret_cast<PFN_NtCreateFile>(GetProcAddress(hNtdll, "NtCreateFile"));
    auto pNtWrite   = reinterpret_cast<PFN_NtWriteFile>(GetProcAddress(hNtdll, "NtWriteFile"));
    auto pNtClose   = reinterpret_cast<PFN_NtClose>(GetProcAddress(hNtdll, "NtClose"));
    auto pRtlInit   = reinterpret_cast<PFN_RtlInitUnicodeString>(GetProcAddress(hNtdll, "RtlInitUnicodeString"));

    if (!pNtAlloc || !pNtProtect || !pNtFree || !pNtQuery || !pNtCreate || !pNtWrite || !pNtClose || !pRtlInit) {
        return 2;
    }

    // 1. Allocate RWX memory via direct NT call and execute a small call-trampoline inside it
    PVOID base = nullptr;
    SIZE_T regionSize = 4096;
    if (pNtAlloc(GetCurrentProcess(), &base, 0, &regionSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE) == 0 && base) {
        // x64 stub: uint64_t CallThunk(void* fn, void* a1, uint64_t a2, void* a3, uint64_t a4)
        // RCX=fn, RDX=a1, R8=a2, R9=a3, [RSP+0x28]=a4
        // Move args down: r10=rcx(fn); rcx=rdx; rdx=r8; r8=r9; r9=[rsp+0x28]; sub rsp,0x38;
        // mov rax,[rsp+0x38+0x30]; mov [rsp+0x20],rax(5th arg=0); call r10; add rsp,0x38; ret
        static const uint8_t kThunk[] = {
            0x49, 0x89, 0xCA,                   // mov r10, rcx
            0x48, 0x89, 0xD1,                   // mov rcx, rdx
            0x4C, 0x89, 0xC2,                   // mov rdx, r8
            0x4D, 0x89, 0xC8,                   // mov r8, r9
            0x4C, 0x8B, 0x4C, 0x24, 0x28,       // mov r9, [rsp+0x28]
            0x48, 0x83, 0xEC, 0x38,             // sub rsp, 0x38
            0x48, 0xC7, 0x44, 0x24, 0x20, 0,0,0,0, // mov qword ptr [rsp+0x20], 0
            0x41, 0xFF, 0xD2,                   // call r10
            0x48, 0x83, 0xC4, 0x38,             // add rsp, 0x38
            0xC3                                // ret
        };
        std::memcpy(base, kThunk, sizeof(kThunk));
        FlushInstructionCache(GetCurrentProcess(), base, sizeof(kThunk));

        using ThunkFn = NTSTATUS(*)(void* target, HANDLE proc, ULONG infoClass, PVOID buf, ULONG len);
        auto thunk = reinterpret_cast<ThunkFn>(base);
        ULONG_PTR debugPort = 0;
        thunk(reinterpret_cast<void*>(pNtQuery), GetCurrentProcess(), 7 /* ProcessDebugPort */, &debugPort, sizeof(debugPort));

        ULONG oldProt = 0;
        pNtProtect(GetCurrentProcess(), &base, &regionSize, PAGE_READWRITE, &oldProt);
        SIZE_T zeroSize = 0;
        pNtFree(GetCurrentProcess(), &base, &zeroSize, MEM_RELEASE);
    }

    // 2. Direct NtCreateFile + NtWriteFile + NtClose
    wchar_t tempDir[MAX_PATH]{};
    GetTempPathW(MAX_PATH, tempDir);
    std::wstring dosPath = std::wstring(L"\\??\\") + tempDir + L"torium_re_nt.bin";

    UNICODE_STRING usPath{};
    pRtlInit(&usPath, dosPath.c_str());

    OBJECT_ATTRIBUTES oa{};
    InitializeObjectAttributes(&oa, &usPath, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    IO_STATUS_BLOCK iosb{};
    HANDLE hFile = nullptr;
    if (pNtCreate(&hFile, GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb, nullptr,
                  FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, 2 /* FILE_CREATE/OVERWRITE */, 0x20 /* SYNCHRONOUS_IO_NONALERT */, nullptr, 0) >= 0) {
        const char payload[] = "TORIUM_RE_DIRECT_NT_PAYLOAD";
        pNtWrite(hFile, nullptr, nullptr, nullptr, &iosb,
                 const_cast<char*>(payload), static_cast<ULONG>(sizeof(payload) - 1), nullptr, nullptr);
        pNtClose(hFile);
    }
    std::wstring winPath = std::wstring(tempDir) + L"torium_re_nt.bin";
    DeleteFileW(winPath.c_str());

    std::printf("torium_re_test_target completed\n");
    return 0;
}
