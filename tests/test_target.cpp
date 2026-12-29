#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winsock2.h>
#include <cstdio>
#include <cstring>
#include <string>

int main(int argc, char** argv) {
    bool triggerLeak = false;
    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) == "--leak") triggerLeak = true;
    }

    wchar_t tempDir[MAX_PATH]{};
    GetTempPathW(MAX_PATH, tempDir);
    std::wstring filePath = std::wstring(tempDir) + L"torium_e2e_sample.txt";

    HANDLE hFile = CreateFileW(
        filePath.c_str(),
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ,
        nullptr,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (hFile != INVALID_HANDLE_VALUE) {
        const char msg[] = "TORIUM_E2E_PAYLOAD";
        DWORD written = 0;
        WriteFile(hFile, msg, static_cast<DWORD>(sizeof(msg) - 1), &written, nullptr);
        CloseHandle(hFile);
    }

    if (triggerLeak) {
        std::wstring leakPath = std::wstring(tempDir) + L"torium_e2e_leak.txt";
        CreateFileW(
            leakPath.c_str(),
            GENERIC_WRITE,
            FILE_SHARE_READ,
            nullptr,
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            nullptr);
        // Intentionally unclosed to exercise HandleTracker leak detection
    }

    DeleteFileW(filePath.c_str());

    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                      0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        BYTE buf[128]{};
        DWORD cb = sizeof(buf);
        RegQueryValueExW(hKey, L"CurrentBuildNumber", nullptr, nullptr, buf, &cb);
        RegCloseKey(hKey);
    }

    LPVOID mem = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (mem) {
        DWORD oldProt = 0;
        VirtualProtect(mem, 4096, PAGE_READONLY, &oldProt);
        VirtualFree(mem, 0, MEM_RELEASE);
    }

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
        if (s != INVALID_SOCKET) {
            closesocket(s);
        }
        WSACleanup();
    }

    std::printf("torium_test_target completed (leak=%d)\n", triggerLeak ? 1 : 0);
    return 0;
}
