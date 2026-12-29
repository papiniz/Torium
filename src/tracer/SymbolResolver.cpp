#include "tracer/SymbolResolver.h"
#include "common/ErrorDecoder.h"
#include <dbghelp.h>
#include <cstdio>

namespace torium {

namespace {

bool ReadRemote(HANDLE hProc, uint64_t addr, void* out, size_t sz) {
    SIZE_T read = 0;
    return ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(addr), out, sz, &read) && read == sz;
}

std::string ReadRemoteCString(HANDLE hProc, uint64_t addr, size_t maxLen = 256) {
    std::string s;
    s.reserve(64);
    for (size_t i = 0; i < maxLen; ++i) {
        char c = 0;
        if (!ReadRemote(hProc, addr + i, &c, 1) || c == '\0') break;
        s.push_back(c);
    }
    return s;
}

} // namespace

std::vector<RemoteExportInfo> SymbolResolver::EnumerateRemoteExports(
    HANDLE hProcess, uint64_t moduleBase, const std::string& moduleName) {

    std::vector<RemoteExportInfo> results;
    if (!hProcess || !moduleBase) return results;

    IMAGE_DOS_HEADER dos{};
    if (!ReadRemote(hProcess, moduleBase, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) {
        return results;
    }

    IMAGE_NT_HEADERS64 nt{};
    if (!ReadRemote(hProcess, moduleBase + dos.e_lfanew, &nt, sizeof(nt)) ||
        nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return results;
    }

    const auto& expDirData = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (expDirData.VirtualAddress == 0 || expDirData.Size == 0) {
        return results;
    }

    IMAGE_EXPORT_DIRECTORY expDir{};
    if (!ReadRemote(hProcess, moduleBase + expDirData.VirtualAddress, &expDir, sizeof(expDir))) {
        return results;
    }

    if (expDir.NumberOfNames == 0 || expDir.NumberOfNames > 32768) {
        return results;
    }

    std::vector<DWORD> funcRvas(expDir.NumberOfFunctions);
    std::vector<DWORD> nameRvas(expDir.NumberOfNames);
    std::vector<WORD>  ordinals(expDir.NumberOfNames);

    if (expDir.NumberOfFunctions > 0 && expDir.NumberOfFunctions <= 65536) {
        if (!ReadRemote(hProcess, moduleBase + expDir.AddressOfFunctions,
                        funcRvas.data(), expDir.NumberOfFunctions * sizeof(DWORD))) {
            return results;
        }
    } else {
        return results;
    }

    if (!ReadRemote(hProcess, moduleBase + expDir.AddressOfNames,
                    nameRvas.data(), expDir.NumberOfNames * sizeof(DWORD))) {
        return results;
    }

    if (!ReadRemote(hProcess, moduleBase + expDir.AddressOfNameOrdinals,
                    ordinals.data(), expDir.NumberOfNames * sizeof(WORD))) {
        return results;
    }

    results.reserve(expDir.NumberOfNames);
    for (DWORD i = 0; i < expDir.NumberOfNames; ++i) {
        WORD ord = ordinals[i];
        if (ord >= funcRvas.size()) continue;
        DWORD rva = funcRvas[ord];
        // Skip forwarder exports so we hook the real target implementation DLL
        if (rva >= expDirData.VirtualAddress && rva < expDirData.VirtualAddress + expDirData.Size) {
            continue;
        }
        std::string name = ReadRemoteCString(hProcess, moduleBase + nameRvas[i], 192);
        if (!name.empty()) {
            results.push_back(RemoteExportInfo{ moduleName, std::move(name), moduleBase + rva });
        }
    }
    return results;
}

std::vector<std::string> SymbolResolver::CaptureRemoteCallStack(
    HANDLE hProcess, HANDLE hThread, const CONTEXT& ctx, size_t maxFrames) {

    std::vector<std::string> frames;
    if (!hProcess || !hThread) return frames;

    CONTEXT workCtx = ctx;
    STACKFRAME64 sf{};
    sf.AddrPC.Offset = workCtx.Rip;
    sf.AddrPC.Mode = AddrModeFlat;
    sf.AddrFrame.Offset = workCtx.Rsp;
    sf.AddrFrame.Mode = AddrModeFlat;
    sf.AddrStack.Offset = workCtx.Rsp;
    sf.AddrStack.Mode = AddrModeFlat;

    for (size_t i = 0; i < maxFrames; ++i) {
        BOOL ok = StackWalk64(
            IMAGE_FILE_MACHINE_AMD64,
            hProcess,
            hThread,
            &sf,
            &workCtx,
            nullptr,
            SymFunctionTableAccess64,
            SymGetModuleBase64,
            nullptr);
        if (!ok || sf.AddrPC.Offset == 0) break;

        char symBuf[sizeof(SYMBOL_INFO) + 256]{};
        auto* sym = reinterpret_cast<SYMBOL_INFO*>(symBuf);
        sym->SizeOfStruct = sizeof(SYMBOL_INFO);
        sym->MaxNameLen = 255;

        IMAGEHLP_MODULEW64 modInfo{};
        modInfo.SizeOfStruct = sizeof(modInfo);
        std::string modName = "?";
        if (SymGetModuleInfoW64(hProcess, sf.AddrPC.Offset, &modInfo)) {
            modName = WideToUtf8(modInfo.ModuleName);
        }

        DWORD64 disp = 0;
        char line[384]{};
        if (SymFromAddr(hProcess, sf.AddrPC.Offset, &disp, sym)) {
            std::snprintf(line, sizeof(line), "%s!%s+0x%llX",
                          modName.c_str(), sym->Name, static_cast<unsigned long long>(disp));
        } else {
            std::snprintf(line, sizeof(line), "%s+0x%llX",
                          modName.c_str(),
                          static_cast<unsigned long long>(sf.AddrPC.Offset - modInfo.BaseOfImage));
        }
        frames.emplace_back(line);
    }
    return frames;
}

} // namespace torium
