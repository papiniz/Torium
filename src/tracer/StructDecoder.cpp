#include "tracer/StructDecoder.h"
#include "common/ErrorDecoder.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <algorithm>
#include <cstdio>

namespace torium {

namespace {

bool ReadRemote(HANDLE hProc, uint64_t addr, void* out, size_t sz) {
    if (!hProc || !addr) return false;
    SIZE_T read = 0;
    return ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(addr), out, sz, &read) && read == sz;
}

std::string ReadWideAt(HANDLE hProc, uint64_t addr, size_t maxChars = 260) {
    if (!addr) return {};
    std::wstring ws;
    ws.reserve(64);
    for (size_t i = 0; i < maxChars; ++i) {
        wchar_t wc = 0;
        if (!ReadRemote(hProc, addr + i * sizeof(wchar_t), &wc, sizeof(wc)) || wc == L'\0') break;
        ws.push_back(wc);
    }
    return WideToUtf8(ws);
}

std::string ReadUnicodeStringAt(HANDLE hProc, uint64_t usPtr) {
    if (!usPtr) return {};
    struct RemoteUS {
        USHORT Length;
        USHORT MaximumLength;
        ULONG  Pad;
        uint64_t Buffer;
    } us{};
    if (!ReadRemote(hProc, usPtr, &us, sizeof(us)) || us.Length == 0 || !us.Buffer) return {};
    size_t wcCount = std::min<size_t>(us.Length / sizeof(wchar_t), 260);
    std::wstring ws(wcCount, L'\0');
    SIZE_T read = 0;
    if (ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(us.Buffer), ws.data(), wcCount * sizeof(wchar_t), &read)) {
        ws.resize(read / sizeof(wchar_t));
        return WideToUtf8(ws);
    }
    return {};
}

std::string ReadAnsiStringAt(HANDLE hProc, uint64_t asPtr) {
    if (!asPtr) return {};
    struct RemoteAS {
        USHORT Length;
        USHORT MaximumLength;
        ULONG  Pad;
        uint64_t Buffer;
    } as{};
    if (!ReadRemote(hProc, asPtr, &as, sizeof(as)) || as.Length == 0 || !as.Buffer) return {};
    size_t cCount = std::min<size_t>(as.Length, 260);
    std::string s(cCount, '\0');
    SIZE_T read = 0;
    if (ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(as.Buffer), s.data(), cCount, &read)) {
        s.resize(read);
        return s;
    }
    return {};
}

} // namespace

bool StructDecoder::DecodeStructArg(HANDLE hProcess,
                                    const std::string& typeName,
                                    uint64_t ptr,
                                    DecodedArg& outArg) {
    if (!ptr) return false;

    if (typeName == "OBJECT_ATTRIBUTES") {
        struct RemoteOA {
            ULONG    Length;
            ULONG    Pad0;
            uint64_t RootDirectory;
            uint64_t ObjectName;
            ULONG    Attributes;
            ULONG    Pad1;
            uint64_t SecurityDescriptor;
            uint64_t SecurityQualityOfService;
        } oa{};
        if (!ReadRemote(hProcess, ptr, &oa, sizeof(oa))) return false;
        std::string objName = ReadUnicodeStringAt(hProcess, oa.ObjectName);
        outArg.stringValue = objName;
        outArg.formatted = objName.empty() ? FormatHex64(ptr) : ("OA(" + objName + ")");
        outArg.fields = {
            {"Length", std::to_string(oa.Length)},
            {"RootDirectory", FormatHex64(oa.RootDirectory)},
            {"ObjectName", objName.empty() ? FormatHex64(oa.ObjectName) : objName},
            {"Attributes", FormatHex64(oa.Attributes)},
            {"SecurityDescriptor", FormatHex64(oa.SecurityDescriptor)}
        };
        return true;
    }

    if (typeName == "UNICODE_STRING") {
        std::string s = ReadUnicodeStringAt(hProcess, ptr);
        outArg.stringValue = s;
        outArg.formatted = s.empty() ? FormatHex64(ptr) : ("U\"" + s + "\"");
        outArg.fields = {{"Buffer", s}};
        return true;
    }

    if (typeName == "ANSI_STRING") {
        std::string s = ReadAnsiStringAt(hProcess, ptr);
        outArg.stringValue = s;
        outArg.formatted = s.empty() ? FormatHex64(ptr) : ("A\"" + s + "\"");
        outArg.fields = {{"Buffer", s}};
        return true;
    }

    if (typeName == "CLIENT_ID") {
        struct RemoteCid {
            uint64_t UniqueProcess;
            uint64_t UniqueThread;
        } cid{};
        if (!ReadRemote(hProcess, ptr, &cid, sizeof(cid))) return false;
        outArg.formatted = "CID(pid=" + std::to_string(cid.UniqueProcess) +
                           ", tid=" + std::to_string(cid.UniqueThread) + ")";
        outArg.fields = {
            {"UniqueProcess", std::to_string(cid.UniqueProcess)},
            {"UniqueThread", std::to_string(cid.UniqueThread)}
        };
        return true;
    }

    if (typeName == "IO_STATUS_BLOCK") {
        struct RemoteIosb {
            uint64_t Status;
            uint64_t Information;
        } iosb{};
        if (!ReadRemote(hProcess, ptr, &iosb, sizeof(iosb))) return false;
        std::string st = FormatNtStatus(static_cast<uint32_t>(iosb.Status));
        outArg.formatted = "IOSB(" + st + ", info=" + std::to_string(iosb.Information) + ")";
        outArg.fields = {
            {"Status", st},
            {"Information", std::to_string(iosb.Information)}
        };
        return true;
    }

    if (typeName == "STARTUPINFOW") {
        struct RemoteStartupInfo {
            DWORD cb;
            DWORD pad0;
            uint64_t lpReserved;
            uint64_t lpDesktop;
            uint64_t lpTitle;
            DWORD dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
            WORD  wShowWindow;
        } si{};
        if (!ReadRemote(hProcess, ptr, &si, sizeof(si))) return false;
        std::string desktop = ReadWideAt(hProcess, si.lpDesktop);
        std::string title = ReadWideAt(hProcess, si.lpTitle);
        outArg.formatted = "STARTUPINFOW(flags=" + FormatHex64(si.dwFlags) + ", show=" + std::to_string(si.wShowWindow) + ")";
        outArg.fields = {
            {"cb", std::to_string(si.cb)},
            {"lpDesktop", desktop},
            {"lpTitle", title},
            {"dwFlags", FormatHex64(si.dwFlags)},
            {"wShowWindow", std::to_string(si.wShowWindow)}
        };
        return true;
    }

    if (typeName == "PROCESS_INFORMATION") {
        struct RemotePi {
            uint64_t hProcess;
            uint64_t hThread;
            DWORD    dwProcessId;
            DWORD    dwThreadId;
        } pi{};
        if (!ReadRemote(hProcess, ptr, &pi, sizeof(pi))) return false;
        outArg.formatted = "PI(pid=" + std::to_string(pi.dwProcessId) + ", tid=" + std::to_string(pi.dwThreadId) + ")";
        outArg.fields = {
            {"hProcess", FormatHex64(pi.hProcess)},
            {"hThread", FormatHex64(pi.hThread)},
            {"dwProcessId", std::to_string(pi.dwProcessId)},
            {"dwThreadId", std::to_string(pi.dwThreadId)}
        };
        return true;
    }

    if (typeName == "SECURITY_ATTRIBUTES") {
        struct RemoteSa {
            DWORD    nLength;
            DWORD    pad0;
            uint64_t lpSecurityDescriptor;
            BOOL     bInheritHandle;
        } sa{};
        if (!ReadRemote(hProcess, ptr, &sa, sizeof(sa))) return false;
        outArg.formatted = std::string("SA(inherit=") + (sa.bInheritHandle ? "TRUE)" : "FALSE)");
        outArg.fields = {
            {"nLength", std::to_string(sa.nLength)},
            {"lpSecurityDescriptor", FormatHex64(sa.lpSecurityDescriptor)},
            {"bInheritHandle", sa.bInheritHandle ? "TRUE" : "FALSE"}
        };
        return true;
    }

    if (typeName == "DATA_BLOB") {
        struct RemoteBlob {
            DWORD    cbData;
            DWORD    pad0;
            uint64_t pbData;
        } blob{};
        if (!ReadRemote(hProcess, ptr, &blob, sizeof(blob))) return false;
        outArg.formatted = "DATA_BLOB(cbData=" + std::to_string(blob.cbData) + ", pbData=" + FormatHex64(blob.pbData) + ")";
        outArg.fields = {
            {"cbData", std::to_string(blob.cbData)},
            {"pbData", FormatHex64(blob.pbData)}
        };
        return true;
    }

    if (typeName == "SOCKADDR") {
        uint16_t family = 0;
        if (!ReadRemote(hProcess, ptr, &family, sizeof(family))) return false;
        if (family == AF_INET) {
            sockaddr_in sa{};
            if (ReadRemote(hProcess, ptr, &sa, sizeof(sa))) {
                char ipBuf[INET_ADDRSTRLEN]{};
                inet_ntop(AF_INET, &sa.sin_addr, ipBuf, sizeof(ipBuf));
                uint16_t port = ntohs(sa.sin_port);
                std::string ep = std::string(ipBuf) + ":" + std::to_string(port);
                outArg.stringValue = ep;
                outArg.formatted = ep;
                outArg.fields = {
                    {"sin_family", "AF_INET"},
                    {"sin_addr", ipBuf},
                    {"sin_port", std::to_string(port)}
                };
                return true;
            }
        } else if (family == AF_INET6) {
            sockaddr_in6 sa6{};
            if (ReadRemote(hProcess, ptr, &sa6, sizeof(sa6))) {
                char ipBuf[INET6_ADDRSTRLEN]{};
                inet_ntop(AF_INET6, &sa6.sin6_addr, ipBuf, sizeof(ipBuf));
                uint16_t port = ntohs(sa6.sin6_port);
                std::string ep = "[" + std::string(ipBuf) + "]:" + std::to_string(port);
                outArg.stringValue = ep;
                outArg.formatted = ep;
                outArg.fields = {
                    {"sin6_family", "AF_INET6"},
                    {"sin6_addr", ipBuf},
                    {"sin6_port", std::to_string(port)}
                };
                return true;
            }
        }
    }

    return false;
}

} // namespace torium
