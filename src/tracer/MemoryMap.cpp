#include "tracer/MemoryMap.h"
#include "common/ErrorDecoder.h"
#include <tlhelp32.h>
#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <fstream>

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

bool ReadRemote(HANDLE hProc, uint64_t addr, void* out, size_t sz) {
    SIZE_T read = 0;
    return ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(addr), out, sz, &read) && read == sz;
}

} // namespace

double MemoryMap::ComputeEntropy(const uint8_t* data, size_t len) {
    if (!data || len == 0) return 0.0;
    size_t counts[256]{};
    for (size_t i = 0; i < len; ++i) counts[data[i]]++;
    double entropy = 0.0;
    const double dlen = static_cast<double>(len);
    for (size_t c : counts) {
        if (c == 0) continue;
        double p = static_cast<double>(c) / dlen;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

bool MemoryMap::HasPeSignature(const uint8_t* data, size_t len) {
    if (!data || len < sizeof(IMAGE_DOS_HEADER)) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(data);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    if (dos->e_lfanew < 0 || static_cast<size_t>(dos->e_lfanew) + sizeof(DWORD) > len) return false;
    DWORD sig = 0;
    std::memcpy(&sig, data + dos->e_lfanew, sizeof(DWORD));
    return sig == IMAGE_NT_SIGNATURE;
}

std::string MemoryMap::FormatProtect(uint32_t protect) {
    uint32_t base = protect & 0xFF;
    std::string out;
    switch (base) {
        case PAGE_NOACCESS:          out = "---"; break;
        case PAGE_READONLY:          out = "R--"; break;
        case PAGE_READWRITE:         out = "RW-"; break;
        case PAGE_WRITECOPY:         out = "WC-"; break;
        case PAGE_EXECUTE:           out = "--X"; break;
        case PAGE_EXECUTE_READ:      out = "R-X"; break;
        case PAGE_EXECUTE_READWRITE: out = "RWX"; break;
        case PAGE_EXECUTE_WRITECOPY: out = "WCX"; break;
        default:                     out = FormatHex64(protect); break;
    }
    if (protect & PAGE_GUARD) out += "+G";
    return out;
}

bool MemoryMap::IsExecutableProtect(uint32_t protect) {
    uint32_t base = protect & 0xFF;
    return base == PAGE_EXECUTE || base == PAGE_EXECUTE_READ ||
           base == PAGE_EXECUTE_READWRITE || base == PAGE_EXECUTE_WRITECOPY;
}

bool MemoryMap::IsRwxProtect(uint32_t protect) {
    uint32_t base = protect & 0xFF;
    return base == PAGE_EXECUTE_READWRITE || base == PAGE_EXECUTE_WRITECOPY;
}

bool MemoryMap::IsSystemModuleName(const std::string& lowerBasename) {
    return lowerBasename == "ntdll.dll" ||
           lowerBasename == "kernel32.dll" ||
           lowerBasename == "kernelbase.dll" ||
           lowerBasename == "advapi32.dll" ||
           lowerBasename == "sechost.dll" ||
           lowerBasename == "ucrtbase.dll" ||
           lowerBasename == "msvcrt.dll" ||
           lowerBasename == "ws2_32.dll" ||
           lowerBasename == "win32u.dll" ||
           lowerBasename == "user32.dll" ||
           lowerBasename == "rpcrt4.dll" ||
           lowerBasename == "bcrypt.dll" ||
           lowerBasename == "crypt32.dll" ||
           lowerBasename == "winhttp.dll";
}

void MemoryMap::RegisterModule(HANDLE hProcess, uint64_t baseAddr, const std::string& fullPath) {
    if (!hProcess || !baseAddr) return;
    for (const auto& existing : m_modules) {
        if (existing.base == baseAddr) return;
    }

    IMAGE_DOS_HEADER dos{};
    if (!ReadRemote(hProcess, baseAddr, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) {
        return;
    }
    IMAGE_NT_HEADERS64 nt{};
    if (!ReadRemote(hProcess, baseAddr + dos.e_lfanew, &nt, sizeof(nt)) ||
        nt.Signature != IMAGE_NT_SIGNATURE) {
        return;
    }

    CachedModule mod;
    mod.name = BasenameOf(fullPath);
    mod.lowerName = ToLowerStr(mod.name);
    mod.base = baseAddr;
    mod.end = baseAddr + nt.OptionalHeader.SizeOfImage;
    mod.isSystem = IsSystemModuleName(mod.lowerName);

    WORD numSections = std::min<WORD>(nt.FileHeader.NumberOfSections, 64);
    uint64_t secTableVa = baseAddr + dos.e_lfanew + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) +
                          nt.FileHeader.SizeOfOptionalHeader;
    std::vector<IMAGE_SECTION_HEADER> secHeaders(numSections);
    if (numSections > 0 &&
        ReadRemote(hProcess, secTableVa, secHeaders.data(), numSections * sizeof(IMAGE_SECTION_HEADER))) {
        for (const auto& sh : secHeaders) {
            char secName[9]{};
            std::memcpy(secName, sh.Name, 8);
            uint32_t vsize = std::max(sh.Misc.VirtualSize, sh.SizeOfRawData);
            if (vsize == 0) continue;
            CachedSection cs;
            cs.name = secName;
            cs.startVa = baseAddr + sh.VirtualAddress;
            cs.endVa = cs.startVa + vsize;
            mod.sections.push_back(std::move(cs));
        }
    }

    m_modules.push_back(std::move(mod));
}

ResolvedLocation MemoryMap::ResolveAddress(HANDLE hProcess, uint64_t addr) const {
    ResolvedLocation loc;
    if (!addr) return loc;

    for (const auto& mod : m_modules) {
        if (addr >= mod.base && addr < mod.end) {
            loc.module = mod.name;
            loc.isSystemDll = mod.isSystem;
            for (const auto& sec : mod.sections) {
                if (addr >= sec.startVa && addr < sec.endVa) {
                    loc.section = sec.name;
                    char buf[256]{};
                    std::snprintf(buf, sizeof(buf), "%s!%s+0x%llX",
                                  mod.name.c_str(), sec.name.c_str(),
                                  static_cast<unsigned long long>(addr - sec.startVa));
                    loc.formatted = buf;
                    return loc;
                }
            }
            char buf[256]{};
            std::snprintf(buf, sizeof(buf), "%s+0x%llX",
                          mod.name.c_str(),
                          static_cast<unsigned long long>(addr - mod.base));
            loc.formatted = buf;
            return loc;
        }
    }

    loc.isUnbacked = true;
    loc.module = "[UNBACKED]";
    if (hProcess) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQueryEx(hProcess, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == sizeof(mbi)) {
            std::string prot = FormatProtect(mbi.Protect);
            loc.section = prot;
            uint64_t base = reinterpret_cast<uint64_t>(mbi.AllocationBase ? mbi.AllocationBase : mbi.BaseAddress);
            char buf[160]{};
            std::snprintf(buf, sizeof(buf), "[UNBACKED:%s @ 0x%llX+0x%llX]",
                          prot.c_str(),
                          static_cast<unsigned long long>(base),
                          static_cast<unsigned long long>(addr - base));
            loc.formatted = buf;
            return loc;
        }
    }
    loc.formatted = FormatHex64(addr);
    return loc;
}

RegionAnalysis MemoryMap::AnalyzeRegion(HANDLE hProcess, uint64_t addr, size_t maxSampleBytes) const {
    RegionAnalysis ra;
    if (!hProcess || !addr) return ra;

    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQueryEx(hProcess, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) != sizeof(mbi)) {
        return ra;
    }

    ra.baseAddress = reinterpret_cast<uint64_t>(mbi.BaseAddress);
    ra.size = static_cast<uint64_t>(mbi.RegionSize);
    ra.protectStr = FormatProtect(mbi.Protect);

    if (mbi.State == MEM_COMMIT && (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) == 0) {
        size_t toRead = static_cast<size_t>(std::min<uint64_t>(ra.size, maxSampleBytes));
        std::vector<uint8_t> buf(toRead);
        SIZE_T totalRead = 0;
        for (size_t off = 0; off < toRead; off += 4096) {
            size_t chunk = std::min<size_t>(4096, toRead - off);
            SIZE_T r = 0;
            if (ReadProcessMemory(hProcess, reinterpret_cast<LPCVOID>(ra.baseAddress + off),
                                  buf.data() + off, chunk, &r)) {
                totalRead = off + r;
            } else {
                break;
            }
        }
        if (totalRead > 0) {
            ra.entropy = ComputeEntropy(buf.data(), totalRead);
            ra.hasPeHeader = HasPeSignature(buf.data(), totalRead);
        }
    }
    return ra;
}

std::vector<MemoryRegionInfo> MemoryMap::SnapshotRegions(HANDLE hProcess, size_t maxRegions) const {
    std::vector<MemoryRegionInfo> regions;
    if (!hProcess) return regions;

    uint64_t cursor = 0;
    const uint64_t limit = 0x7FFFFFFF0000ULL;
    MEMORY_BASIC_INFORMATION mbi{};

    while (cursor < limit && regions.size() < maxRegions &&
           VirtualQueryEx(hProcess, reinterpret_cast<LPCVOID>(cursor), &mbi, sizeof(mbi)) == sizeof(mbi)) {
        uint64_t base = reinterpret_cast<uint64_t>(mbi.BaseAddress);
        uint64_t sz = static_cast<uint64_t>(mbi.RegionSize);
        if (sz == 0) break;

        if (mbi.State == MEM_COMMIT) {
            MemoryRegionInfo info;
            info.baseAddress = base;
            info.size = sz;
            info.protect = mbi.Protect;
            info.protectStr = FormatProtect(mbi.Protect);
            info.stateStr = "COMMIT";
            info.typeStr = (mbi.Type == MEM_IMAGE) ? "IMAGE"
                         : (mbi.Type == MEM_MAPPED) ? "MAPPED" : "PRIVATE";
            info.isExec = IsExecutableProtect(mbi.Protect);
            info.isRwx = IsRwxProtect(mbi.Protect);

            for (const auto& mod : m_modules) {
                if (base >= mod.base && base < mod.end) {
                    info.ownerModule = mod.name;
                    for (const auto& sec : mod.sections) {
                        if (base >= sec.startVa && base < sec.endVa) {
                            info.sectionName = sec.name;
                            break;
                        }
                    }
                    break;
                }
            }
            if (info.ownerModule.empty() && info.isExec) {
                info.ownerModule = "[UNBACKED]";
            }
            if ((info.isRwx || (info.isExec && mbi.Type == MEM_PRIVATE)) &&
                (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) == 0) {
                auto ra = AnalyzeRegion(hProcess, base, 16384);
                info.entropy = ra.entropy;
                info.hasPeHeader = ra.hasPeHeader;
            }
            regions.push_back(std::move(info));
        }

        if (base + sz <= cursor) break;
        cursor = base + sz;
    }
    return regions;
}

bool MemoryMap::DumpRegionToFile(HANDLE hProcess, uint64_t baseAddr, uint64_t size,
                                 const std::string& outPath, std::string& outError) {
    if (!hProcess || !baseAddr || size == 0) {
        outError = "Invalid process handle, base address, or size.";
        return false;
    }
    const uint64_t capped = std::min<uint64_t>(size, 64ULL * 1024 * 1024);
    std::ofstream f(Utf8ToWide(outPath), std::ios::binary);
    if (!f) {
        outError = "Failed to open dump output file: " + outPath;
        return false;
    }

    std::vector<uint8_t> page(4096);
    uint64_t written = 0;
    for (uint64_t off = 0; off < capped; off += 4096) {
        size_t chunk = static_cast<size_t>(std::min<uint64_t>(4096, capped - off));
        SIZE_T read = 0;
        std::fill(page.begin(), page.end(), uint8_t{0});
        ReadProcessMemory(hProcess, reinterpret_cast<LPCVOID>(baseAddr + off), page.data(), chunk, &read);
        f.write(reinterpret_cast<const char*>(page.data()), static_cast<std::streamsize>(chunk));
        written += chunk;
    }
    return written > 0;
}

std::vector<ProcessInfoEntry> MemoryMap::EnumerateUserProcesses() {
    std::vector<ProcessInfoEntry> list;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return list;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID <= 4) continue;
            ProcessInfoEntry entry;
            entry.pid = pe.th32ProcessID;
            entry.name = WideToUtf8(pe.szExeFile);

            HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
            if (hProc) {
                wchar_t pathBuf[MAX_PATH * 2]{};
                DWORD len = _countof(pathBuf);
                if (QueryFullProcessImageNameW(hProc, 0, pathBuf, &len)) {
                    entry.path = WideToUtf8(pathBuf);
                }
                BOOL isWow64 = FALSE;
                if (IsWow64Process(hProc, &isWow64)) {
                    entry.is64Bit = !isWow64;
                }
                CloseHandle(hProc);
            }
            list.push_back(std::move(entry));
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    std::sort(list.begin(), list.end(), [](const ProcessInfoEntry& a, const ProcessInfoEntry& b) {
        return a.pid < b.pid;
    });
    return list;
}

void MemoryMap::Clear() {
    m_modules.clear();
}

} // namespace torium
