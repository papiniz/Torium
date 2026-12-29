#include "cli/CliRunner.h"
#include "common/ErrorDecoder.h"
#include <windows.h>
#include <string>
#include <vector>

int wmain(int argc, wchar_t* argv[]) {
    SetConsoleOutputCP(CP_UTF8);
    std::vector<std::string> args;
    for (int i = 1; i < argc; ++i) {
        args.push_back(torium::WideToUtf8(argv[i]));
    }
    return torium::RunCli(args);
}
