#include "cli/CliRunner.h"
#include "common/ErrorDecoder.h"
#include "ui/WebViewHost.h"
#include <windows.h>
#include <shellapi.h>
#include <cstdio>
#include <string>
#include <vector>

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int nCmdShow) {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    std::vector<std::string> args;
    if (argv) {
        for (int i = 1; i < argc; ++i) {
            args.push_back(torium::WideToUtf8(argv[i]));
        }
        LocalFree(argv);
    }

    if (!args.empty()) {
        if (AttachConsole(ATTACH_PARENT_PROCESS) || AllocConsole()) {
            FILE* fOut = nullptr;
            FILE* fErr = nullptr;
            freopen_s(&fOut, "CONOUT$", "w", stdout);
            freopen_s(&fErr, "CONOUT$", "w", stderr);
            SetConsoleOutputCP(CP_UTF8);
        }
        return torium::RunCli(args);
    }

    return torium::RunDesktopStudio(nCmdShow);
}
