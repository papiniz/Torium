#include "tracer/DebugTracer.h"
#include "tracer/MemoryMap.h"
#include "tracer/StructDecoder.h"
#include "tracer/SymbolResolver.h"
#include "common/ErrorDecoder.h"
#include <windows.h>
#include <winternl.h>
#include <dbghelp.h>
#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <unordered_map>

namespace torium {

namespace {

std::string ToLowerStr(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

std::string BasenameOf(const std::string& p) {
    size_t pos = p.find_last_of("\\/");
    return (pos == std::string::npos) ? p : p.substr(pos + 1);
}

std::string HandlePathToWin32(HANDLE hFile) {
    if (!hFile) return {};
    wchar_t pathBuf[MAX_PATH * 2]{};
    DWORD len = GetFinalPathNameByHandleW(hFile, pathBuf, _countof(pathBuf), FILE_NAME_NORMALIZED);
    if (len == 0 || len >= _countof(pathBuf)) return {};
    std::string p = WideToUtf8(pathBuf);
    if (p.rfind("\\\\?\\", 0) == 0) p = p.substr(4);
    return p;
}

bool ReadRemoteMem(HANDLE hProc, uint64_t addr, void* out, size_t sz) {
    if (!addr) return false;
    SIZE_T read = 0;
    return ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(addr), out, sz, &read) && read == sz;
}

bool WriteRemoteByte(HANDLE hProc, uint64_t addr, uint8_t b) {
    DWORD oldProt = 0;
    if (!VirtualProtectEx(hProc, reinterpret_cast<LPVOID>(addr), 1, PAGE_EXECUTE_READWRITE, &oldProt)) {
        return false;
    }
    SIZE_T written = 0;
    BOOL ok = WriteProcessMemory(hProc, reinterpret_cast<LPVOID>(addr), &b, 1, &written);
    DWORD dummy = 0;
    VirtualProtectEx(hProc, reinterpret_cast<LPVOID>(addr), 1, oldProt, &dummy);
    FlushInstructionCache(hProc, reinterpret_cast<LPCVOID>(addr), 1);
    return ok && written == 1;
}

bool ReadRemoteByte(HANDLE hProc, uint64_t addr, uint8_t& out) {
    return ReadRemoteMem(hProc, addr, &out, 1);
}

std::string ReadRemoteAnsi(HANDLE hProc, uint64_t addr, size_t maxChars = 260) {
    if (!addr) return {};
    std::string out;
    out.reserve(64);
    for (size_t i = 0; i < maxChars; ++i) {
        char c = 0;
        if (!ReadRemoteMem(hProc, addr + i, &c, 1) || c == '\0') break;
        out.push_back(c);
    }
    return out;
}

std::string ReadRemoteWide(HANDLE hProc, uint64_t addr, size_t maxChars = 260) {
    if (!addr) return {};
    std::wstring ws;
    ws.reserve(64);
    for (size_t i = 0; i < maxChars; ++i) {
        wchar_t wc = 0;
        if (!ReadRemoteMem(hProc, addr + i * sizeof(wchar_t), &wc, sizeof(wchar_t)) || wc == L'\0') break;
        ws.push_back(wc);
    }
    return WideToUtf8(ws);
}

std::string FormatBufferHexPreview(HANDLE hProc, uint64_t ptr, uint64_t len) {
    if (!ptr || len == 0) return {};
    size_t n = static_cast<size_t>(std::min<uint64_t>(len, 64));
    std::vector<uint8_t> buf(n, 0);
    SIZE_T read = 0;
    if (!ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(ptr), buf.data(), n, &read) || read == 0) {
        return {};
    }
    buf.resize(read);
    std::string hexPart;
    std::string ascPart;
    for (size_t i = 0; i < buf.size(); ++i) {
        char hx[4]{};
        std::snprintf(hx, sizeof(hx), "%02X", buf[i]);
        if (i > 0) hexPart.push_back(' ');
        hexPart += hx;
        ascPart.push_back((buf[i] >= 0x20 && buf[i] <= 0x7E) ? static_cast<char>(buf[i]) : '.');
    }
    if (len > read) hexPart += " ...";
    return hexPart + "  |  " + ascPart;
}

uint32_t ReadThreadLastError(HANDLE hProc, HANDLE hThread) {
    using PFN_NtQueryInformationThread = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static auto fn = reinterpret_cast<PFN_NtQueryInformationThread>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationThread"));
    if (!fn || !hThread) return 0;

    struct THREAD_BASIC_INFO_LOCAL {
        NTSTATUS ExitStatus;
        PVOID    TebBaseAddress;
        PVOID    ClientIdUniqueProcess;
        PVOID    ClientIdUniqueThread;
        ULONG_PTR AffinityMask;
        LONG     Priority;
        LONG     BasePriority;
    } tbi{};
    ULONG retLen = 0;
    if (fn(hThread, 0, &tbi, sizeof(tbi), &retLen) < 0 || !tbi.TebBaseAddress) {
        return 0;
    }
    uint32_t lastErr = 0;
    ReadRemoteMem(hProc, reinterpret_cast<uint64_t>(tbi.TebBaseAddress) + 0x68, &lastErr, sizeof(lastErr));
    return lastErr;
}

uint64_t NowMicros() {
    static const auto t0 = std::chrono::steady_clock::now();
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - t0).count());
}

uint64_t NowUtcMs() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
}

ResolvedLocation ResolveNonSystemCaller(HANDLE hProcess,
                                        HANDLE hThread,
                                        const CONTEXT& ctx,
                                        uint64_t directRetAddr,
                                        const MemoryMap& memMap,
                                        bool symInitialized) {
    ResolvedLocation direct = memMap.ResolveAddress(hProcess, directRetAddr);
    if (!direct.isSystemDll || !symInitialized) {
        return direct;
    }

    CONTEXT walkCtx = ctx;
    STACKFRAME64 sf{};
    sf.AddrPC.Offset = walkCtx.Rip;
    sf.AddrPC.Mode = AddrModeFlat;
    sf.AddrFrame.Offset = walkCtx.Rsp;
    sf.AddrFrame.Mode = AddrModeFlat;
    sf.AddrStack.Offset = walkCtx.Rsp;
    sf.AddrStack.Mode = AddrModeFlat;

    for (int i = 0; i < 10; ++i) {
        if (!StackWalk64(IMAGE_FILE_MACHINE_AMD64, hProcess, hThread, &sf, &walkCtx,
                         nullptr, SymFunctionTableAccess64, SymGetModuleBase64, nullptr)) {
            break;
        }
        if (sf.AddrPC.Offset == 0) break;
        if (i == 0) continue;
        ResolvedLocation loc = memMap.ResolveAddress(hProcess, sf.AddrPC.Offset);
        if (!loc.isSystemDll) {
            return loc;
        }
    }
    return direct;
}

struct EntryBp {
    uint64_t         address = 0;
    uint8_t          origByte = 0;
    std::string      moduleName;
    const ApiSchema* schema = nullptr;
};

struct ReturnBp {
    uint8_t origByte = 0;
    int     refCount = 0;
};

struct HwSlot {
    uint64_t         address = 0;
    std::string      moduleName;
    const ApiSchema* schema = nullptr;
};

struct PendingCall {
    uint64_t         seq = 0;
    uint64_t         parentSeq = 0;
    uint32_t         depth = 0;
    const ApiSchema* schema = nullptr;
    std::string      moduleName;
    uint64_t         entryAddr = 0;
    uint64_t         returnAddr = 0;
    uint64_t         startUs = 0;
    ResolvedLocation caller;
    uint64_t         callerAddr = 0;
    std::string      bufferHexPreview;
    std::vector<DecodedArg> args;
    std::vector<std::string> stack;
};

void ApplyHwRegsToThread(HANDLE hThread, const std::vector<HwSlot>& slots, uint64_t activeReturnDr3) {
    if (!hThread) return;
    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(hThread, &ctx)) return;

    ctx.Dr0 = (slots.size() > 0) ? slots[0].address : 0;
    ctx.Dr1 = (slots.size() > 1) ? slots[1].address : 0;
    ctx.Dr2 = (slots.size() > 2) ? slots[2].address : 0;
    ctx.Dr3 = (activeReturnDr3 != 0) ? activeReturnDr3 : ((slots.size() > 3) ? slots[3].address : 0);

    DWORD64 dr7 = 0;
    if (ctx.Dr0) dr7 |= (1ULL << 0);
    if (ctx.Dr1) dr7 |= (1ULL << 2);
    if (ctx.Dr2) dr7 |= (1ULL << 4);
    if (ctx.Dr3) dr7 |= (1ULL << 6);
    ctx.Dr6 = 0;
    ctx.Dr7 = dr7;
    SetThreadContext(hThread, &ctx);
}

bool IsStructType(const std::string& t) {
    return t == "OBJECT_ATTRIBUTES" || t == "UNICODE_STRING" || t == "ANSI_STRING" ||
           t == "CLIENT_ID" || t == "IO_STATUS_BLOCK" || t == "STARTUPINFOW" ||
           t == "PROCESS_INFORMATION" || t == "SECURITY_ATTRIBUTES" ||
           t == "DATA_BLOB" || t == "SOCKADDR";
}

} // namespace

DebugTracer::DebugTracer(const SchemaRegistry& schema) : m_schema(schema) {}

bool DebugTracer::RunSession(const TraceOptions& opts,
                             TraceSession& outSession,
                             std::string& outError,
                             const LiveEventCallback& onEvent) {
    outSession = TraceSession{};
    outSession.targetPath = opts.targetExe;
    outSession.commandLine = opts.targetArgs;
    outSession.startedUtcMs = NowUtcMs();
    outSession.engineMode = opts.useHardwareBp ? "HW_DR0_3" : (opts.ntOnly ? "INT3_NT_ONLY" : "INT3");

    HANDLE hProcess = nullptr;
    DWORD  targetPid = 0;
    bool   launchedByUs = false;

    if (opts.attachPid != 0) {
        if (!DebugActiveProcess(opts.attachPid)) {
            outError = "DebugActiveProcess failed: " + FormatWin32Error(GetLastError());
            return false;
        }
        DebugSetProcessKillOnExit(FALSE);
        targetPid = opts.attachPid;
        hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, targetPid);
        if (opts.targetExe.empty() && hProcess) {
            wchar_t pBuf[MAX_PATH * 2]{};
            DWORD pLen = _countof(pBuf);
            if (QueryFullProcessImageNameW(hProcess, 0, pBuf, &pLen)) {
                outSession.targetPath = WideToUtf8(pBuf);
            }
        }
    } else {
        if (opts.targetExe.empty()) {
            outError = "Target executable path is required.";
            return false;
        }
        std::wstring cmd = L"\"" + Utf8ToWide(opts.targetExe) + L"\"";
        if (!opts.targetArgs.empty()) {
            cmd += L" " + Utf8ToWide(opts.targetArgs);
        }
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        if (!CreateProcessW(
                nullptr,
                cmd.data(),
                nullptr,
                nullptr,
                FALSE,
                DEBUG_ONLY_THIS_PROCESS | CREATE_NEW_CONSOLE,
                nullptr,
                nullptr,
                &si,
                &pi)) {
            outError = "CreateProcessW failed: " + FormatWin32Error(GetLastError());
            return false;
        }
        launchedByUs = true;
        targetPid = pi.dwProcessId;
        hProcess = pi.hProcess;
        CloseHandle(pi.hThread);
    }

    outSession.rootPid = targetPid;

    std::unordered_map<DWORD, HANDLE> threads;
    std::unordered_map<uint64_t, EntryBp> entryBps;
    std::unordered_map<uint64_t, ReturnBp> retBps;
    std::vector<HwSlot> hwSlots;
    std::unordered_map<DWORD, uint64_t> hwReturnByTid;
    std::unordered_map<DWORD, std::vector<PendingCall>> pendingCalls;
    std::unordered_map<DWORD, uint64_t> rearmEntry;
    std::unordered_map<DWORD, uint64_t> rearmReturn;
    std::unordered_map<std::string, DynamicImportEntry> dynImportsMap;
    HandleTracker handleTracker;
    MemoryMap memMap;
    std::vector<MemoryRegionInfo> latestRegions;

    auto recordDynamicImport = [&](const ResolvedLocation& caller,
                                   uint64_t callerAddr,
                                   const std::string& targetMod,
                                   const std::string& targetApi,
                                   uint64_t resolvedAddr,
                                   const std::string& via) {
        if (caller.module.empty() || targetApi.empty()) return;
        std::string key = caller.module + "|" + caller.section + "|" + targetMod + "|" + targetApi + "|" + via;
        auto it = dynImportsMap.find(key);
        if (it != dynImportsMap.end()) {
            it->second.hitCount++;
            if (resolvedAddr != 0) it->second.resolvedAddress = resolvedAddr;
        } else {
            dynImportsMap[key] = DynamicImportEntry{
                caller.module,
                caller.section,
                callerAddr,
                targetMod,
                targetApi,
                resolvedAddr,
                via,
                1
            };
        }
    };

    auto categoryAllowed = [&](const std::string& cat) {
        if (opts.categories.empty()) return true;
        std::string lc = ToLowerStr(cat);
        for (const auto& c : opts.categories) {
            if (ToLowerStr(c) == lc) return true;
        }
        return false;
    };

    std::vector<std::string> effectiveApiFilter = opts.apiFilter;
    if (opts.useHardwareBp && effectiveApiFilter.empty()) {
        effectiveApiFilter = {
            "NtAllocateVirtualMemory",
            "NtProtectVirtualMemory",
            "NtCreateFile",
            "LdrGetProcedureAddress"
        };
    }

    auto apiAllowed = [&](const std::string& name) {
        if (effectiveApiFilter.empty()) return true;
        std::string ln = ToLowerStr(name);
        for (const auto& a : effectiveApiFilter) {
            if (ToLowerStr(a) == ln) return true;
        }
        return false;
    };

    auto suspendOtherThreads = [&](DWORD activeTid) {
        for (const auto& [tid, th] : threads) {
            if (tid != activeTid && th) SuspendThread(th);
        }
    };

    auto resumeOtherThreads = [&](DWORD activeTid) {
        for (const auto& [tid, th] : threads) {
            if (tid != activeTid && th) ResumeThread(th);
        }
    };

    auto installHooksForModule = [&](uint64_t baseAddr, const std::string& modPath) {
        std::string modBase = ToLowerStr(BasenameOf(modPath));
        if (modBase.empty() || !hProcess) return;
        if (opts.ntOnly && !opts.useHardwareBp && modBase != "ntdll.dll") return;

        auto exports = SymbolResolver::EnumerateRemoteExports(hProcess, baseAddr, modBase);
        for (const auto& exp : exports) {
            const ApiSchema* schema = m_schema.FindApi(modBase, exp.funcName);
            if (!schema) continue;
            if (!categoryAllowed(schema->category) || !apiAllowed(schema->name)) continue;

            if (opts.useHardwareBp) {
                if (hwSlots.size() >= 4) continue;
                bool dup = false;
                for (const auto& hs : hwSlots) {
                    if (hs.address == exp.address) { dup = true; break; }
                }
                if (dup) continue;
                hwSlots.push_back(HwSlot{ exp.address, modBase, schema });
                for (const auto& [tid, th] : threads) {
                    auto rIt = hwReturnByTid.find(tid);
                    ApplyHwRegsToThread(th, hwSlots, (rIt != hwReturnByTid.end()) ? rIt->second : 0);
                }
            } else {
                if (entryBps.count(exp.address)) continue;
                uint8_t orig = 0;
                if (!ReadRemoteByte(hProcess, exp.address, orig)) continue;
                if (!WriteRemoteByte(hProcess, exp.address, 0xCC)) continue;
                entryBps[exp.address] = EntryBp{ exp.address, orig, modBase, schema };
            }
        }
    };

    struct PendingModule {
        uint64_t base;
        std::string path;
    };
    std::vector<PendingModule> pendingModules;
    bool firstSystemBpSeen = false;
    bool symInitialized = false;
    uint64_t oepAddress = 0;
    uint8_t oepOrigByte = 0;
    bool oepArmed = false;
    uint64_t nextSeq = 1;
    const ULONGLONG startTick = GetTickCount64();

    auto decodeArgsOnEntry = [&](const ApiSchema* schema, const CONTEXT& ctx, PendingCall& call) {
        for (size_t i = 0; i < schema->args.size(); ++i) {
            const auto& as = schema->args[i];
            uint64_t raw = 0;
            if (i == 0) raw = ctx.Rcx;
            else if (i == 1) raw = ctx.Rdx;
            else if (i == 2) raw = ctx.R8;
            else if (i == 3) raw = ctx.R9;
            else ReadRemoteMem(hProcess, ctx.Rsp + 8 + i * 8, &raw, sizeof(raw));

            if (as.type == "DWORD" || as.type == "HEX32" || as.type == "BOOL") {
                raw &= 0xFFFFFFFFULL;
            }

            DecodedArg da;
            da.name = as.name;
            da.type = as.type;
            da.direction = as.dir;
            da.rawValue = raw;

            if (as.type == "LPCWSTR") {
                da.stringValue = ReadRemoteWide(hProcess, raw);
                da.formatted = da.stringValue.empty() ? FormatHex64(raw) : ("L\"" + da.stringValue + "\"");
            } else if (as.type == "LPCSTR") {
                da.stringValue = ReadRemoteAnsi(hProcess, raw);
                da.formatted = da.stringValue.empty() ? FormatHex64(raw) : ("\"" + da.stringValue + "\"");
            } else if (IsStructType(as.type)) {
                if (!StructDecoder::DecodeStructArg(hProcess, as.type, raw, da)) {
                    da.formatted = FormatHex64(raw);
                }
            } else if (as.type == "HANDLE" || as.type == "HKEY") {
                da.resolvedHandle = handleTracker.Resolve(raw);
                if (!as.enumName.empty()) {
                    std::string ef = m_schema.FormatEnumOrFlags(as.enumName, as.isFlags, raw);
                    if (!ef.empty()) da.resolvedHandle = ef;
                }
                da.formatted = da.resolvedHandle.empty()
                    ? FormatHex64(raw)
                    : (FormatHex64(raw) + " (" + da.resolvedHandle + ")");
            } else if (!as.enumName.empty()) {
                std::string ef = m_schema.FormatEnumOrFlags(as.enumName, as.isFlags, raw);
                da.formatted = ef.empty() ? FormatHex64(raw) : ef;
            } else if (as.type == "DWORD" || as.type == "SIZE_T") {
                da.formatted = std::to_string(raw);
            } else if (as.type == "BOOL") {
                da.formatted = (raw != 0) ? "TRUE" : "FALSE";
            } else {
                da.formatted = FormatHex64(raw);
            }

            call.args.push_back(std::move(da));
        }

        if (schema->bufferPtrArg >= 0 && schema->bufferLenArg >= 0 &&
            static_cast<size_t>(schema->bufferPtrArg) < call.args.size() &&
            static_cast<size_t>(schema->bufferLenArg) < call.args.size()) {
            if (schema->args[schema->bufferPtrArg].dir == "in") {
                call.bufferHexPreview = FormatBufferHexPreview(
                    hProcess,
                    call.args[schema->bufferPtrArg].rawValue,
                    call.args[schema->bufferLenArg].rawValue);
            }
        }
    };

    auto finalizeCall = [&](PendingCall&& call, DWORD pid, DWORD tid, uint64_t retVal, uint32_t lastErr) {
        for (size_t i = 0; i < call.args.size() && i < call.schema->args.size(); ++i) {
            auto& da = call.args[i];
            const auto& as = call.schema->args[i];
            if ((as.dir == "out" || as.dir == "inout") && da.rawValue != 0) {
                if (as.type == "PHANDLE" || as.type == "PHKEY") {
                    uint64_t outH = 0;
                    if (ReadRemoteMem(hProcess, da.rawValue, &outH, sizeof(outH))) {
                        da.formatted = FormatHex64(outH);
                    }
                } else if (as.type == "LPDWORD") {
                    uint32_t outD = 0;
                    if (ReadRemoteMem(hProcess, da.rawValue, &outD, sizeof(outD))) {
                        da.formatted = std::to_string(outD);
                    }
                } else if (IsStructType(as.type)) {
                    StructDecoder::DecodeStructArg(hProcess, as.type, da.rawValue, da);
                }
            }
        }

        if (call.bufferHexPreview.empty() &&
            call.schema->bufferPtrArg >= 0 && call.schema->bufferLenArg >= 0 &&
            static_cast<size_t>(call.schema->bufferPtrArg) < call.args.size() &&
            static_cast<size_t>(call.schema->bufferLenArg) < call.args.size()) {
            call.bufferHexPreview = FormatBufferHexPreview(
                hProcess,
                call.args[call.schema->bufferPtrArg].rawValue,
                call.args[call.schema->bufferLenArg].rawValue);
        }

        if (!call.schema->opensHandleKind.empty()) {
            uint64_t openedHandle = 0;
            bool succeeded = false;
            if (call.schema->returnType == "NTSTATUS") {
                succeeded = static_cast<int32_t>(retVal) >= 0;
            } else if (call.schema->returnType == "LSTATUS") {
                succeeded = (retVal == 0);
            } else if (call.schema->returnType == "HANDLE" || call.schema->returnType == "SOCKET") {
                succeeded = (retVal != 0 && retVal != static_cast<uint64_t>(-1));
            }

            if (succeeded) {
                if (call.schema->handleOutArg >= 0 &&
                    static_cast<size_t>(call.schema->handleOutArg) < call.args.size()) {
                    ReadRemoteMem(hProcess, call.args[call.schema->handleOutArg].rawValue,
                                  &openedHandle, sizeof(openedHandle));
                } else {
                    openedHandle = retVal;
                }
                std::string resName;
                if (call.schema->handleNameArg >= 0 &&
                    static_cast<size_t>(call.schema->handleNameArg) < call.args.size()) {
                    resName = call.args[call.schema->handleNameArg].stringValue;
                }
                handleTracker.OnOpen(openedHandle, call.schema->opensHandleKind,
                                     resName, call.seq, call.schema->name);
            }
        }

        if (call.schema->closesHandleArg >= 0 &&
            static_cast<size_t>(call.schema->closesHandleArg) < call.args.size()) {
            handleTracker.OnClose(call.args[call.schema->closesHandleArg].rawValue, call.seq);
        }

        // Dynamic Import Reconstruction
        if (call.schema->name == "GetProcAddress" && retVal != 0 && call.args.size() >= 2 && !call.args[1].stringValue.empty()) {
            auto modLoc = memMap.ResolveAddress(hProcess, call.args[0].rawValue);
            recordDynamicImport(call.caller, call.callerAddr,
                                modLoc.module.empty() ? "module" : modLoc.module,
                                call.args[1].stringValue, retVal, "GetProcAddress");
        } else if (call.schema->name == "LdrGetProcedureAddress" &&
                   static_cast<int32_t>(retVal) >= 0 && call.args.size() >= 4 && !call.args[1].stringValue.empty()) {
            uint64_t resolved = 0;
            ReadRemoteMem(hProcess, call.args[3].rawValue, &resolved, sizeof(resolved));
            auto modLoc = memMap.ResolveAddress(hProcess, call.args[0].rawValue);
            recordDynamicImport(call.caller, call.callerAddr,
                                modLoc.module.empty() ? "module" : modLoc.module,
                                call.args[1].stringValue, resolved, "LdrGetProcedureAddress");
        } else if (call.moduleName == "ntdll.dll" && !call.caller.isSystemDll) {
            recordDynamicImport(call.caller, call.callerAddr,
                                "ntdll.dll", call.schema->name, call.entryAddr, "DirectNT");
        }

        // Code Transition / Executable Memory Watcher
        if (call.schema->category == "Memory") {
            uint64_t regionAddr = 0;
            uint64_t regionProtect = 0;
            bool okCall = false;
            if (call.schema->name == "VirtualAlloc" && retVal != 0 && call.args.size() >= 4) {
                regionAddr = retVal;
                regionProtect = call.args[3].rawValue;
                okCall = true;
            } else if (call.schema->name == "VirtualProtect" && retVal != 0 && call.args.size() >= 3) {
                regionAddr = call.args[0].rawValue;
                regionProtect = call.args[2].rawValue;
                okCall = true;
            } else if (call.schema->name == "NtAllocateVirtualMemory" && static_cast<int32_t>(retVal) >= 0 && call.args.size() >= 6) {
                ReadRemoteMem(hProcess, call.args[1].rawValue, &regionAddr, sizeof(regionAddr));
                regionProtect = call.args[5].rawValue;
                okCall = true;
            } else if (call.schema->name == "NtProtectVirtualMemory" && static_cast<int32_t>(retVal) >= 0 && call.args.size() >= 4) {
                ReadRemoteMem(hProcess, call.args[1].rawValue, &regionAddr, sizeof(regionAddr));
                regionProtect = call.args[3].rawValue;
                okCall = true;
            }

            if (okCall && regionAddr != 0 && MemoryMap::IsExecutableProtect(static_cast<uint32_t>(regionProtect))) {
                auto ra = memMap.AnalyzeRegion(hProcess, regionAddr, 65536);
                if (ra.baseAddress != 0) {
                    outSession.codeTransitions.push_back(CodeTransitionAlert{
                        call.seq,
                        ra.baseAddress,
                        ra.size,
                        ra.protectStr,
                        ra.entropy,
                        ra.hasPeHeader,
                        call.caller.formatted,
                        call.schema->name
                    });
                }
            }
            latestRegions = memMap.SnapshotRegions(hProcess);
        } else if (call.schema->name == "LdrLoadDll") {
            latestRegions = memMap.SnapshotRegions(hProcess);
        }

        if (outSession.events.size() < opts.maxEvents) {
            TraceEvent te;
            te.seq = call.seq;
            te.parentSeq = call.parentSeq;
            te.depth = call.depth;
            te.timestampUs = call.startUs;
            te.pid = pid;
            te.tid = tid;
            te.source = "user";
            te.category = call.schema->category;
            te.module = call.moduleName;
            te.api = call.schema->name;
            te.callerAddress = call.callerAddr;
            te.callerModule = call.caller.module;
            te.callerSection = call.caller.section;
            te.callerFormatted = call.caller.formatted;
            te.bufferHexPreview = std::move(call.bufferHexPreview);
            te.args = std::move(call.args);
            te.returnValue = retVal;
            te.lastError = lastErr;
            te.durationUs = NowMicros() - call.startUs;
            te.callStack = std::move(call.stack);

            if (call.schema->returnType == "NTSTATUS") {
                te.returnFormatted = FormatNtStatus(static_cast<uint32_t>(retVal));
                if (static_cast<int32_t>(retVal) < 0) te.errorText = te.returnFormatted;
            } else if (call.schema->returnType == "LSTATUS") {
                te.returnFormatted = FormatWin32Error(static_cast<uint32_t>(retVal));
                if (retVal != 0) te.errorText = te.returnFormatted;
            } else if (call.schema->returnType == "BOOL") {
                te.returnFormatted = (retVal != 0) ? "TRUE" : "FALSE";
                if (retVal == 0) te.errorText = FormatWin32Error(lastErr);
            } else {
                te.returnFormatted = FormatHex64(retVal);
                if (retVal == 0 || retVal == static_cast<uint64_t>(-1)) {
                    te.errorText = FormatWin32Error(lastErr);
                }
            }

            if (onEvent) onEvent(te);
            outSession.events.push_back(std::move(te));
        }
    };

    DEBUG_EVENT ev{};
    bool running = true;
    while (running) {
        if (opts.stopFlag && opts.stopFlag->load()) {
            outSession.warnings.push_back("Session stopped by user.");
            if (launchedByUs && hProcess) {
                TerminateProcess(hProcess, 0);
            }
            break;
        }
        if (opts.timeoutMs > 0 && (GetTickCount64() - startTick) >= opts.timeoutMs) {
            outSession.warnings.push_back("Session reached timeout (" + std::to_string(opts.timeoutMs) + " ms).");
            if (launchedByUs && hProcess) {
                TerminateProcess(hProcess, 1);
            }
            break;
        }

        if (!WaitForDebugEvent(&ev, 100)) {
            if (GetLastError() == ERROR_SEM_TIMEOUT) continue;
            break;
        }

        DWORD contStatus = DBG_CONTINUE;

        switch (ev.dwDebugEventCode) {
            case CREATE_PROCESS_DEBUG_EVENT: {
                if (!hProcess && ev.u.CreateProcessInfo.hProcess) {
                    hProcess = ev.u.CreateProcessInfo.hProcess;
                }
                if (ev.u.CreateProcessInfo.hThread) {
                    HANDLE dupThread = nullptr;
                    DuplicateHandle(GetCurrentProcess(), ev.u.CreateProcessInfo.hThread,
                                    GetCurrentProcess(), &dupThread, 0, FALSE, DUPLICATE_SAME_ACCESS);
                    threads[ev.dwThreadId] = dupThread;
                }
                std::string exePath = HandlePathToWin32(ev.u.CreateProcessInfo.hFile);
                if (exePath.empty()) exePath = outSession.targetPath;
                if (ev.u.CreateProcessInfo.hFile) {
                    CloseHandle(ev.u.CreateProcessInfo.hFile);
                }
                if (hProcess && !symInitialized) {
                    SymSetOptions(SYMOPT_UNDNAME | SYMOPT_NO_PROMPTS);
                    symInitialized = SymInitialize(hProcess, nullptr, FALSE) != FALSE;
                }
                if (hProcess && ev.u.CreateProcessInfo.lpBaseOfImage) {
                    oepAddress = reinterpret_cast<uint64_t>(ev.u.CreateProcessInfo.lpStartAddress);
                    uint64_t imgBase = reinterpret_cast<uint64_t>(ev.u.CreateProcessInfo.lpBaseOfImage);
                    memMap.RegisterModule(hProcess, imgBase, exePath);
                    if (symInitialized && !exePath.empty()) {
                        SymLoadModuleExW(hProcess, nullptr, Utf8ToWide(exePath).c_str(), nullptr,
                                         imgBase, 0, nullptr, 0);
                    }
                }
                break;
            }

            case CREATE_THREAD_DEBUG_EVENT: {
                if (ev.u.CreateThread.hThread) {
                    HANDLE dupThread = nullptr;
                    DuplicateHandle(GetCurrentProcess(), ev.u.CreateThread.hThread,
                                    GetCurrentProcess(), &dupThread, 0, FALSE, DUPLICATE_SAME_ACCESS);
                    threads[ev.dwThreadId] = dupThread;
                    if (opts.useHardwareBp && firstSystemBpSeen && !hwSlots.empty()) {
                        ApplyHwRegsToThread(dupThread, hwSlots, 0);
                    }
                }
                break;
            }

            case EXIT_THREAD_DEBUG_EVENT: {
                auto it = threads.find(ev.dwThreadId);
                if (it != threads.end()) {
                    if (it->second) CloseHandle(it->second);
                    threads.erase(it);
                }
                pendingCalls.erase(ev.dwThreadId);
                hwReturnByTid.erase(ev.dwThreadId);
                break;
            }

            case LOAD_DLL_DEBUG_EVENT: {
                std::string dllPath = HandlePathToWin32(ev.u.LoadDll.hFile);
                if (ev.u.LoadDll.hFile) {
                    CloseHandle(ev.u.LoadDll.hFile);
                }
                if (!dllPath.empty() && hProcess && ev.u.LoadDll.lpBaseOfDll) {
                    uint64_t base = reinterpret_cast<uint64_t>(ev.u.LoadDll.lpBaseOfDll);
                    memMap.RegisterModule(hProcess, base, dllPath);
                    if (symInitialized) {
                        SymLoadModuleExW(hProcess, nullptr, Utf8ToWide(dllPath).c_str(), nullptr,
                                         base, 0, nullptr, 0);
                    }
                    if (firstSystemBpSeen) {
                        installHooksForModule(base, dllPath);
                        if (opts.useHardwareBp && !hwSlots.empty()) {
                            auto itT = threads.find(ev.dwThreadId);
                            if (itT != threads.end()) {
                                auto rIt = hwReturnByTid.find(ev.dwThreadId);
                                ApplyHwRegsToThread(itT->second, hwSlots, (rIt != hwReturnByTid.end()) ? rIt->second : 0);
                            }
                        }
                    } else {
                        pendingModules.push_back(PendingModule{ base, dllPath });
                    }
                }
                break;
            }

            case EXIT_PROCESS_DEBUG_EVENT: {
                outSession.exitCode = ev.u.ExitProcess.dwExitCode;
                running = false;
                break;
            }

            case EXCEPTION_DEBUG_EVENT: {
                const auto& exc = ev.u.Exception.ExceptionRecord;
                uint64_t excAddr = reinterpret_cast<uint64_t>(exc.ExceptionAddress);
                auto thIt = threads.find(ev.dwThreadId);
                HANDLE hThread = (thIt != threads.end()) ? thIt->second : nullptr;

                if (exc.ExceptionCode == EXCEPTION_BREAKPOINT) {
                    if (!firstSystemBpSeen) {
                        firstSystemBpSeen = true;
                        for (const auto& pm : pendingModules) {
                            installHooksForModule(pm.base, pm.path);
                        }
                        pendingModules.clear();
                        if (opts.useHardwareBp && oepAddress != 0 && opts.attachPid == 0 &&
                            ReadRemoteByte(hProcess, oepAddress, oepOrigByte) &&
                            WriteRemoteByte(hProcess, oepAddress, 0xCC)) {
                            oepArmed = true;
                        }
                        latestRegions = memMap.SnapshotRegions(hProcess);
                        contStatus = DBG_CONTINUE;
                        break;
                    }

                    if (!hThread) {
                        contStatus = DBG_EXCEPTION_NOT_HANDLED;
                        break;
                    }

                    if (oepArmed && excAddr == oepAddress) {
                        WriteRemoteByte(hProcess, oepAddress, oepOrigByte);
                        oepArmed = false;
                        CONTEXT ctx{};
                        ctx.ContextFlags = CONTEXT_CONTROL;
                        if (GetThreadContext(hThread, &ctx)) {
                            ctx.Rip = oepAddress;
                            SetThreadContext(hThread, &ctx);
                        }
                        ApplyHwRegsToThread(hThread, hwSlots, 0);
                        contStatus = DBG_CONTINUE;
                        break;
                    }

                    auto retIt = retBps.find(excAddr);
                    auto& stack = pendingCalls[ev.dwThreadId];
                    if (retIt != retBps.end() && !stack.empty() && stack.back().returnAddr == excAddr) {
                        CONTEXT ctx{};
                        ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
                        GetThreadContext(hThread, &ctx);
                        ctx.Rip = excAddr;

                        WriteRemoteByte(hProcess, excAddr, retIt->second.origByte);

                        uint64_t retVal = ctx.Rax;
                        uint32_t lastErr = ReadThreadLastError(hProcess, hThread);

                        while (!stack.empty() && stack.back().returnAddr == excAddr) {
                            PendingCall call = std::move(stack.back());
                            stack.pop_back();
                            retIt->second.refCount--;
                            finalizeCall(std::move(call), ev.dwProcessId, ev.dwThreadId, retVal, lastErr);
                        }

                        if (retIt->second.refCount > 0) {
                            ctx.EFlags |= 0x100;
                            rearmReturn[ev.dwThreadId] = excAddr;
                            suspendOtherThreads(ev.dwThreadId);
                        } else {
                            retBps.erase(retIt);
                        }
                        SetThreadContext(hThread, &ctx);
                        break;
                    }

                    auto entIt = entryBps.find(excAddr);
                    if (entIt != entryBps.end()) {
                        const EntryBp& bp = entIt->second;

                        CONTEXT ctx{};
                        ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
                        GetThreadContext(hThread, &ctx);

                        uint64_t retAddr = 0;
                        ReadRemoteMem(hProcess, ctx.Rsp, &retAddr, sizeof(retAddr));

                        auto& stackRef = pendingCalls[ev.dwThreadId];
                        PendingCall call;
                        call.seq = nextSeq++;
                        call.depth = static_cast<uint32_t>(stackRef.size());
                        call.parentSeq = stackRef.empty() ? 0 : stackRef.back().seq;
                        call.schema = bp.schema;
                        call.moduleName = bp.moduleName;
                        call.entryAddr = excAddr;
                        call.returnAddr = retAddr;
                        call.startUs = NowMicros();
                        call.callerAddr = retAddr;
                        call.caller = ResolveNonSystemCaller(hProcess, hThread, ctx, retAddr, memMap, symInitialized);

                        if (opts.captureStacks && symInitialized) {
                            call.stack = SymbolResolver::CaptureRemoteCallStack(hProcess, hThread, ctx, 6);
                        }
                        decodeArgsOnEntry(bp.schema, ctx, call);

                        if (retAddr != 0) {
                            auto rIt = retBps.find(retAddr);
                            if (rIt == retBps.end()) {
                                uint8_t retOrig = 0;
                                if (ReadRemoteByte(hProcess, retAddr, retOrig) &&
                                    WriteRemoteByte(hProcess, retAddr, 0xCC)) {
                                    retBps[retAddr] = ReturnBp{ retOrig, 1 };
                                }
                            } else {
                                rIt->second.refCount++;
                            }
                        }

                        stackRef.push_back(std::move(call));

                        WriteRemoteByte(hProcess, excAddr, bp.origByte);
                        ctx.Rip = excAddr;
                        ctx.EFlags |= 0x100;
                        SetThreadContext(hThread, &ctx);
                        rearmEntry[ev.dwThreadId] = excAddr;
                        suspendOtherThreads(ev.dwThreadId);
                    } else {
                        contStatus = DBG_EXCEPTION_NOT_HANDLED;
                    }
                } else if (exc.ExceptionCode == EXCEPTION_SINGLE_STEP) {
                    bool handled = false;
                    auto eIt = rearmEntry.find(ev.dwThreadId);
                    if (eIt != rearmEntry.end()) {
                        WriteRemoteByte(hProcess, eIt->second, 0xCC);
                        rearmEntry.erase(eIt);
                        resumeOtherThreads(ev.dwThreadId);
                        handled = true;
                    }
                    auto rIt = rearmReturn.find(ev.dwThreadId);
                    if (rIt != rearmReturn.end()) {
                        WriteRemoteByte(hProcess, rIt->second, 0xCC);
                        rearmReturn.erase(rIt);
                        resumeOtherThreads(ev.dwThreadId);
                        handled = true;
                    }

                    if (!handled && opts.useHardwareBp && hThread) {
                        CONTEXT ctx{};
                        ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_DEBUG_REGISTERS;
                        if (GetThreadContext(hThread, &ctx)) {
                            uint64_t dr6 = ctx.Dr6;
                            auto& stack = pendingCalls[ev.dwThreadId];
                            auto hwRetIt = hwReturnByTid.find(ev.dwThreadId);
                            uint64_t expectedRet = (hwRetIt != hwReturnByTid.end()) ? hwRetIt->second : 0;

                            if ((dr6 & (1ULL << 3)) && expectedRet != 0 && excAddr == expectedRet &&
                                !stack.empty() && stack.back().returnAddr == excAddr) {
                                uint64_t retVal = ctx.Rax;
                                uint32_t lastErr = ReadThreadLastError(hProcess, hThread);
                                while (!stack.empty() && stack.back().returnAddr == excAddr) {
                                    PendingCall call = std::move(stack.back());
                                    stack.pop_back();
                                    finalizeCall(std::move(call), ev.dwProcessId, ev.dwThreadId, retVal, lastErr);
                                }
                                hwReturnByTid.erase(ev.dwThreadId);
                                ctx.Dr3 = (hwSlots.size() > 3) ? hwSlots[3].address : 0;
                                ctx.Dr6 = 0;
                                ctx.Dr7 = 0;
                                if (ctx.Dr0) ctx.Dr7 |= (1ULL << 0);
                                if (ctx.Dr1) ctx.Dr7 |= (1ULL << 2);
                                if (ctx.Dr2) ctx.Dr7 |= (1ULL << 4);
                                if (ctx.Dr3) ctx.Dr7 |= (1ULL << 6);
                                ctx.EFlags |= 0x10000;
                                SetThreadContext(hThread, &ctx);
                                handled = true;
                            } else {
                                int hitSlot = -1;
                                for (int s = 0; s < static_cast<int>(hwSlots.size()) && s < 4; ++s) {
                                    if ((dr6 & (1ULL << s)) && hwSlots[s].address == excAddr) {
                                        hitSlot = s;
                                        break;
                                    }
                                }
                                if (hitSlot >= 0) {
                                    const HwSlot& hs = hwSlots[hitSlot];
                                    uint64_t retAddr = 0;
                                    ReadRemoteMem(hProcess, ctx.Rsp, &retAddr, sizeof(retAddr));

                                    PendingCall call;
                                    call.seq = nextSeq++;
                                    call.depth = static_cast<uint32_t>(stack.size());
                                    call.parentSeq = stack.empty() ? 0 : stack.back().seq;
                                    call.schema = hs.schema;
                                    call.moduleName = hs.moduleName;
                                    call.entryAddr = excAddr;
                                    call.returnAddr = retAddr;
                                    call.startUs = NowMicros();
                                    call.callerAddr = retAddr;
                                    call.caller = ResolveNonSystemCaller(hProcess, hThread, ctx, retAddr, memMap, symInitialized);
                                    if (opts.captureStacks && symInitialized) {
                                        call.stack = SymbolResolver::CaptureRemoteCallStack(hProcess, hThread, ctx, 6);
                                    }
                                    decodeArgsOnEntry(hs.schema, ctx, call);
                                    stack.push_back(std::move(call));

                                    if (retAddr != 0) {
                                        hwReturnByTid[ev.dwThreadId] = retAddr;
                                        ctx.Dr3 = retAddr;
                                        ctx.Dr7 |= (1ULL << 6);
                                    }
                                    ctx.Dr6 = 0;
                                    ctx.EFlags |= 0x10000;
                                    SetThreadContext(hThread, &ctx);
                                    handled = true;
                                }
                            }
                        }
                    }

                    contStatus = handled ? DBG_CONTINUE : DBG_EXCEPTION_NOT_HANDLED;
                } else {
                    contStatus = DBG_EXCEPTION_NOT_HANDLED;
                }
                break;
            }

            default:
                break;
        }

        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, contStatus);
    }

    if (hProcess) {
        if (oepArmed && oepAddress != 0) {
            WriteRemoteByte(hProcess, oepAddress, oepOrigByte);
        }
        for (const auto& [addr, bp] : entryBps) {
            WriteRemoteByte(hProcess, addr, bp.origByte);
        }
        for (const auto& [addr, rbp] : retBps) {
            WriteRemoteByte(hProcess, addr, rbp.origByte);
        }
        if (opts.useHardwareBp) {
            for (const auto& [tid, th] : threads) {
                ApplyHwRegsToThread(th, {}, 0);
            }
        }
        if (symInitialized) SymCleanup(hProcess);
    }

    for (auto& [tid, th] : threads) {
        if (th) CloseHandle(th);
    }
    if (opts.attachPid != 0) {
        DebugActiveProcessStop(targetPid);
    }
    if (hProcess) CloseHandle(hProcess);

    outSession.endedUtcMs = NowUtcMs();
    outSession.leakedHandles = handleTracker.GetUnclosedHandles();
    outSession.memoryRegions = std::move(latestRegions);
    for (auto& [k, di] : dynImportsMap) {
        outSession.dynamicImports.push_back(std::move(di));
    }
    std::sort(outSession.dynamicImports.begin(), outSession.dynamicImports.end(),
              [](const DynamicImportEntry& a, const DynamicImportEntry& b) {
                  return a.hitCount > b.hitCount;
              });
    return true;
}

} // namespace torium
