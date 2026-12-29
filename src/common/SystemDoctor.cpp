#include "common/SystemDoctor.h"
#include "common/ErrorDecoder.h"
#include "kernel/DriverClient.h"
#include <windows.h>
#include <winternl.h>
#include <filesystem>
#include <cstdio>

namespace fs = std::filesystem;

namespace torium {

namespace {

std::string ReadRegistryDwordString(HKEY root, const wchar_t* subkey, const wchar_t* valueName) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
        return "Unknown";
    }
    DWORD val = 0;
    DWORD cb = sizeof(val);
    DWORD type = 0;
    LSTATUS st = RegQueryValueExW(hKey, valueName, nullptr, &type, reinterpret_cast<LPBYTE>(&val), &cb);
    RegCloseKey(hKey);
    if (st != ERROR_SUCCESS || type != REG_DWORD) return "Unknown";
    return val != 0 ? "Enabled" : "Disabled";
}

bool CheckIsElevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elev{};
    DWORD retLen = 0;
    BOOL ok = GetTokenInformation(token, TokenElevation, &elev, sizeof(elev), &retLen);
    CloseHandle(token);
    return ok && elev.TokenIsElevated != 0;
}

bool QueryCodeIntegrityTestSigning() {
    using PFN_NtQuerySystemInformation = NTSTATUS(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
    auto ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return false;
    auto fn = reinterpret_cast<PFN_NtQuerySystemInformation>(
        GetProcAddress(ntdll, "NtQuerySystemInformation"));
    if (!fn) return false;

    struct SYSTEM_CODEINTEGRITY_INFORMATION_LOCAL {
        ULONG Length;
        ULONG CodeIntegrityOptions;
    } sci{ sizeof(SYSTEM_CODEINTEGRITY_INFORMATION_LOCAL), 0 };

    ULONG retLen = 0;
    NTSTATUS st = fn(103 /* SystemCodeIntegrityInformation */, &sci, sizeof(sci), &retLen);
    if (st < 0) return false;
    constexpr ULONG kTestSignFlag = 0x00000002;
    return (sci.CodeIntegrityOptions & kTestSignFlag) != 0;
}

std::string QueryWindowsBuildString() {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
        return "Windows x64";
    }
    auto readStr = [&](const wchar_t* name) -> std::string {
        wchar_t buf[128]{};
        DWORD cb = sizeof(buf);
        DWORD type = 0;
        if (RegQueryValueExW(hKey, name, nullptr, &type, reinterpret_cast<LPBYTE>(buf), &cb) == ERROR_SUCCESS &&
            (type == REG_SZ || type == REG_EXPAND_SZ)) {
            return WideToUtf8(buf);
        }
        return {};
    };
    std::string prod = readStr(L"ProductName");
    std::string disp = readStr(L"DisplayVersion");
    std::string build = readStr(L"CurrentBuildNumber");
    DWORD ubr = 0;
    DWORD cbUbr = sizeof(ubr);
    RegQueryValueExW(hKey, L"UBR", nullptr, nullptr, reinterpret_cast<LPBYTE>(&ubr), &cbUbr);
    RegCloseKey(hKey);

    char out[256]{};
    std::snprintf(out, sizeof(out), "%s %s (Build %s.%lu)",
                  prod.empty() ? "Windows" : prod.c_str(),
                  disp.c_str(),
                  build.empty() ? "?" : build.c_str(),
                  static_cast<unsigned long>(ubr));
    return out;
}

bool QueryWebView2Version(std::string& outVer) {
    const wchar_t* keys[] = {
        L"SOFTWARE\\WOW6432Node\\Microsoft\\EdgeUpdate\\Clients\\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
        L"SOFTWARE\\Microsoft\\EdgeUpdate\\Clients\\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
    };
    for (const wchar_t* k : keys) {
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, k, 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
            wchar_t ver[128]{};
            DWORD cb = sizeof(ver);
            if (RegQueryValueExW(hKey, L"pv", nullptr, nullptr, reinterpret_cast<LPBYTE>(ver), &cb) == ERROR_SUCCESS) {
                RegCloseKey(hKey);
                outVer = WideToUtf8(ver);
                return !outVer.empty();
            }
            RegCloseKey(hKey);
        }
    }
    return false;
}

} // namespace

SystemDoctorReport RunSystemDoctor() {
    SystemDoctorReport r;
    r.osVersion = QueryWindowsBuildString();

    SYSTEM_INFO si{};
    GetNativeSystemInfo(&si);
    r.architecture = (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64) ? "x64" : "other";
    r.isAdmin = CheckIsElevated();
    r.testSigningEnabled = QueryCodeIntegrityTestSigning();
    r.hvciStatus = ReadRegistryDwordString(
        HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
        L"Enabled");
    r.secureBootStatus = ReadRegistryDwordString(
        HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
        L"UEFISecureBootEnabled");
    r.webView2Installed = QueryWebView2Version(r.webView2Version);

    wchar_t exePath[MAX_PATH]{};
    GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    fs::path base = fs::path(exePath).parent_path();
    fs::path drvCandidate = base / "ToriumDrv.sys";
    if (!fs::exists(drvCandidate)) {
        drvCandidate = base.parent_path().parent_path() / "driver" / "ToriumDrv.sys";
    }
    r.driverPresentOnDisk = fs::exists(drvCandidate);
    r.driverPath = r.driverPresentOnDisk ? WideToUtf8(drvCandidate.wstring()) : "";
    r.driverLoaded = DriverClient::IsDeviceAccessible();
    return r;
}

} // namespace torium
