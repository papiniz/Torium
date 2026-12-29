#pragma once

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>
#include <windows.h>

namespace torium {

struct RemoteExportInfo {
    std::string moduleName;
    std::string funcName;
    uint64_t    address = 0;
};

class SymbolResolver {
public:
    static std::vector<RemoteExportInfo> EnumerateRemoteExports(HANDLE hProcess, uint64_t moduleBase, const std::string& moduleName);
    static std::vector<std::string> CaptureRemoteCallStack(HANDLE hProcess, HANDLE hThread, const CONTEXT& ctx, size_t maxFrames = 6);
};

} // namespace torium
