#include "common/ErrorDecoder.h"
#include <windows.h>
#include <cstdio>

namespace torium {

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    int needed = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), needed);
    return out;
}

std::string FormatHex64(uint64_t value) {
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "0x%llX", static_cast<unsigned long long>(value));
    return buf;
}

std::string FormatWin32Error(uint32_t errorCode) {
    if (errorCode == 0) return "ERROR_SUCCESS";
    wchar_t* msgBuf = nullptr;
    DWORD len = FormatMessageW(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr,
        errorCode,
        MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US),
        reinterpret_cast<LPWSTR>(&msgBuf),
        0,
        nullptr);

    std::string text;
    if (len > 0 && msgBuf) {
        std::wstring ws(msgBuf, len);
        while (!ws.empty() && (ws.back() == L'\r' || ws.back() == L'\n' || ws.back() == L' ')) {
            ws.pop_back();
        }
        text = WideToUtf8(ws);
        LocalFree(msgBuf);
    } else {
        text = "Win32Error";
    }
    return FormatHex64(errorCode) + " (" + text + ")";
}

std::string FormatNtStatus(uint32_t status) {
    switch (status) {
        case 0x00000000: return "STATUS_SUCCESS (0x00000000)";
        case 0x00000103: return "STATUS_PENDING (0x00000103)";
        case 0xC0000005: return "STATUS_ACCESS_VIOLATION (0xC0000005)";
        case 0xC0000008: return "STATUS_INVALID_HANDLE (0xC0000008)";
        case 0xC000000D: return "STATUS_INVALID_PARAMETER (0xC000000D)";
        case 0xC000000F: return "STATUS_NO_SUCH_FILE (0xC000000F)";
        case 0xC0000022: return "STATUS_ACCESS_DENIED (0xC0000022)";
        case 0xC0000034: return "STATUS_OBJECT_NAME_NOT_FOUND (0xC0000034)";
        case 0xC0000035: return "STATUS_OBJECT_NAME_COLLISION (0xC0000035)";
        case 0xC000003A: return "STATUS_OBJECT_PATH_NOT_FOUND (0xC000003A)";
        case 0xC00000BB: return "STATUS_NOT_SUPPORTED (0xC00000BB)";
        case 0x80000005: return "STATUS_BUFFER_OVERFLOW (0x80000005)";
        default: break;
    }

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll) {
        wchar_t* msgBuf = nullptr;
        DWORD len = FormatMessageW(
            FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS,
            ntdll,
            status,
            MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US),
            reinterpret_cast<LPWSTR>(&msgBuf),
            0,
            nullptr);
        if (len > 0 && msgBuf) {
            std::wstring ws(msgBuf, len);
            while (!ws.empty() && (ws.back() == L'\r' || ws.back() == L'\n' || ws.back() == L' ')) {
                ws.pop_back();
            }
            LocalFree(msgBuf);
            return FormatHex64(status) + " (" + WideToUtf8(ws) + ")";
        }
    }
    return FormatHex64(status);
}

} // namespace torium
