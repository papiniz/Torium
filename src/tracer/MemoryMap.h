#pragma once

#include "common/Types.h"
#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

namespace torium {

struct ResolvedLocation {
    std::string module;
    std::string section;
    std::string formatted;
    bool        isSystemDll = false;
    bool        isUnbacked = false;
};

struct RegionAnalysis {
    uint64_t    baseAddress = 0;
    uint64_t    size = 0;
    std::string protectStr;
    double      entropy = 0.0;
    bool        hasPeHeader = false;
};

class MemoryMap {
public:
    void RegisterModule(HANDLE hProcess, uint64_t baseAddr, const std::string& fullPath);
    ResolvedLocation ResolveAddress(HANDLE hProcess, uint64_t addr) const;
    std::vector<MemoryRegionInfo> SnapshotRegions(HANDLE hProcess, size_t maxRegions = 1024) const;
    RegionAnalysis AnalyzeRegion(HANDLE hProcess, uint64_t addr, size_t maxSampleBytes = 65536) const;
    void Clear();

    static double ComputeEntropy(const uint8_t* data, size_t len);
    static bool HasPeSignature(const uint8_t* data, size_t len);
    static bool DumpRegionToFile(HANDLE hProcess, uint64_t baseAddr, uint64_t size,
                                 const std::string& outPath, std::string& outError);
    static std::vector<ProcessInfoEntry> EnumerateUserProcesses();

    static std::string FormatProtect(uint32_t protect);
    static bool IsExecutableProtect(uint32_t protect);
    static bool IsRwxProtect(uint32_t protect);
    static bool IsSystemModuleName(const std::string& lowerBasename);

private:
    struct CachedSection {
        std::string name;
        uint64_t    startVa = 0;
        uint64_t    endVa = 0;
    };
    struct CachedModule {
        std::string name;
        std::string lowerName;
        uint64_t    base = 0;
        uint64_t    end = 0;
        bool        isSystem = false;
        std::vector<CachedSection> sections;
    };

    std::vector<CachedModule> m_modules;
};

} // namespace torium
