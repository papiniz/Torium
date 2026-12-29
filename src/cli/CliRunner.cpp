#include "cli/CliRunner.h"
#include "common/SystemDoctor.h"
#include "common/ErrorDecoder.h"
#include "schema/SchemaRegistry.h"
#include "tracer/DebugTracer.h"
#include "tracer/MemoryMap.h"
#include "kernel/KernelEtwSession.h"
#include "kernel/DriverClient.h"
#include "export/CppReproducer.h"
#include "export/ReScriptExporter.h"
#include "export/TraceDiff.h"
#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>

namespace torium {

namespace {

std::vector<std::string> SplitCsv(const std::string& s) {
    std::vector<std::string> out;
    std::stringstream ss(s);
    std::string item;
    while (std::getline(ss, item, ',')) {
        if (!item.empty()) out.push_back(item);
    }
    return out;
}

bool LoadSessionFile(const std::string& path, TraceSession& out, std::string& err) {
    std::ifstream f(path, std::ios::binary);
    if (!f) {
        err = "Failed to open session file: " + path;
        return false;
    }
    try {
        nlohmann::json j;
        f >> j;
        out = j.get<TraceSession>();
        return true;
    } catch (const std::exception& ex) {
        err = std::string("Invalid .torium JSON: ") + ex.what();
        return false;
    }
}

bool SaveTextFile(const std::string& path, const std::string& text) {
    std::ofstream f(path, std::ios::binary);
    if (!f) return false;
    f.write(text.data(), static_cast<std::streamsize>(text.size()));
    return static_cast<bool>(f);
}

void PrintHelp() {
    std::printf(
        "Torium v1.0.0 - Windows x64 Reverse-Engineering API Tracer & Kernel Observer\n\n"
        "Usage:\n"
        "  torium-cli doctor [--json]\n"
        "  torium-cli ps [--json]\n"
        "  torium-cli trace --launch <exe> [--args \"...\"] [--pid <pid>] [--cat File,Registry,Memory,Network,Loader,Crypto]\n"
        "                   [--api NtCreateFile,...] [--nt-only] [--hw-bp] [--schema extra.json] [--stacks]\n"
        "                   [--timeout 15000] [--out session.torium] [--export-cpp repro.cpp]\n"
        "                   [--export-re notes.py] [--re-format idapython|x64dbg]\n"
        "  torium-cli dump --pid <pid> --base <hex> --size <hex> --out region.bin\n"
        "  torium-cli kernel [--seconds 3] [--pid <pid>] [--driver] [--out kernel.torium]\n"
        "  torium-cli diff <runA.torium> <runB.torium> [--json]\n"
        "  torium-cli export-cpp <session.torium> [--out repro.cpp]\n"
        "  torium-cli export-re <session.torium> [--format idapython|x64dbg] [--out notes.py]\n");
}

} // namespace

int RunCli(const std::vector<std::string>& args) {
    if (args.empty() || args[0] == "--help" || args[0] == "-h" || args[0] == "help") {
        PrintHelp();
        return 0;
    }

    const std::string& cmd = args[0];

    if (cmd == "doctor") {
        bool jsonOut = (args.size() > 1 && args[1] == "--json");
        auto rep = RunSystemDoctor();
        if (jsonOut) {
            nlohmann::json j{
                {"osVersion", rep.osVersion},
                {"architecture", rep.architecture},
                {"isAdmin", rep.isAdmin},
                {"testSigningEnabled", rep.testSigningEnabled},
                {"hvciStatus", rep.hvciStatus},
                {"secureBootStatus", rep.secureBootStatus},
                {"webView2Installed", rep.webView2Installed},
                {"webView2Version", rep.webView2Version},
                {"driverPresentOnDisk", rep.driverPresentOnDisk},
                {"driverLoaded", rep.driverLoaded},
                {"driverPath", rep.driverPath}
            };
            std::printf("%s\n", j.dump(2).c_str());
        } else {
            std::printf("Torium System Doctor\n");
            std::printf("  OS:           %s (%s)\n", rep.osVersion.c_str(), rep.architecture.c_str());
            std::printf("  Admin:        %s\n", rep.isAdmin ? "Yes" : "No");
            std::printf("  TestSigning:  %s\n", rep.testSigningEnabled ? "Enabled" : "Disabled");
            std::printf("  HVCI:         %s\n", rep.hvciStatus.c_str());
            std::printf("  SecureBoot:   %s\n", rep.secureBootStatus.c_str());
            std::printf("  WebView2:     %s (%s)\n",
                        rep.webView2Installed ? "Installed" : "Missing",
                        rep.webView2Version.c_str());
            std::printf("  ToriumDrv:    %s%s\n",
                        rep.driverLoaded ? "Loaded" : (rep.driverPresentOnDisk ? "On disk (not loaded)" : "Not built"),
                        rep.driverPath.empty() ? "" : (" [" + rep.driverPath + "]").c_str());
        }
        return 0;
    }

    if (cmd == "ps") {
        bool jsonOut = (args.size() > 1 && args[1] == "--json");
        auto procs = MemoryMap::EnumerateUserProcesses();
        if (jsonOut) {
            nlohmann::json arr = nlohmann::json::array();
            for (const auto& p : procs) {
                arr.push_back({{"pid", p.pid}, {"name", p.name}, {"path", p.path}, {"is64Bit", p.is64Bit}});
            }
            std::printf("%s\n", arr.dump(2).c_str());
        } else {
            std::printf("%-8s %-6s %-32s %s\n", "PID", "Arch", "Name", "Path");
            for (const auto& p : procs) {
                std::printf("%-8u %-6s %-32s %s\n",
                            p.pid, p.is64Bit ? "x64" : "x86", p.name.c_str(), p.path.c_str());
            }
        }
        return 0;
    }

    if (cmd == "dump") {
        uint32_t pid = 0;
        uint64_t base = 0;
        uint64_t size = 0;
        std::string outPath;
        for (size_t i = 1; i + 1 < args.size(); ++i) {
            if (args[i] == "--pid") pid = std::stoul(args[++i]);
            else if (args[i] == "--base") base = std::strtoull(args[++i].c_str(), nullptr, 16);
            else if (args[i] == "--size") size = std::strtoull(args[++i].c_str(), nullptr, 16);
            else if (args[i] == "--out") outPath = args[++i];
        }
        if (pid == 0 || base == 0 || size == 0 || outPath.empty()) {
            std::fprintf(stderr, "Usage: torium-cli dump --pid <pid> --base <hex> --size <hex> --out region.bin\n");
            return 2;
        }
        HANDLE hProc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!hProc) {
            std::fprintf(stderr, "OpenProcess failed: %s\n", FormatWin32Error(GetLastError()).c_str());
            return 1;
        }
        std::string err;
        bool ok = MemoryMap::DumpRegionToFile(hProc, base, size, outPath, err);
        CloseHandle(hProc);
        if (!ok) {
            std::fprintf(stderr, "Dump failed: %s\n", err.c_str());
            return 1;
        }
        std::printf("Dumped 0x%llX bytes from PID %u @ 0x%llX -> %s\n",
                    static_cast<unsigned long long>(size), pid,
                    static_cast<unsigned long long>(base), outPath.c_str());
        return 0;
    }

    if (cmd == "trace") {
        TraceOptions opts;
        std::string outSessionPath;
        std::string exportCppPath;
        std::string exportRePath;
        ReScriptFormat reFmt = ReScriptFormat::IdaPython;
        std::string extraSchemaPath;
        bool quiet = false;

        for (size_t i = 1; i < args.size(); ++i) {
            const auto& a = args[i];
            if (a == "--launch" && i + 1 < args.size()) opts.targetExe = args[++i];
            else if (a == "--args" && i + 1 < args.size()) opts.targetArgs = args[++i];
            else if (a == "--pid" && i + 1 < args.size()) opts.attachPid = std::stoul(args[++i]);
            else if (a == "--cat" && i + 1 < args.size()) opts.categories = SplitCsv(args[++i]);
            else if (a == "--api" && i + 1 < args.size()) opts.apiFilter = SplitCsv(args[++i]);
            else if (a == "--timeout" && i + 1 < args.size()) opts.timeoutMs = std::stoul(args[++i]);
            else if (a == "--stacks") opts.captureStacks = true;
            else if (a == "--nt-only") opts.ntOnly = true;
            else if (a == "--hw-bp") opts.useHardwareBp = true;
            else if (a == "--quiet") quiet = true;
            else if (a == "--out" && i + 1 < args.size()) outSessionPath = args[++i];
            else if (a == "--export-cpp" && i + 1 < args.size()) exportCppPath = args[++i];
            else if (a == "--export-re" && i + 1 < args.size()) exportRePath = args[++i];
            else if (a == "--re-format" && i + 1 < args.size()) {
                std::string f = args[++i];
                reFmt = (f == "x64dbg") ? ReScriptFormat::X64Dbg : ReScriptFormat::IdaPython;
            }
            else if (a == "--schema" && i + 1 < args.size()) extraSchemaPath = args[++i];
        }

        SchemaRegistry schema;
        if (!schema.LoadEmbeddedResource()) {
            schema.LoadFromFile("schemas/win32_core.json");
        }
        if (!extraSchemaPath.empty() && !schema.LoadFromFile(extraSchemaPath)) {
            std::fprintf(stderr, "Failed to load schema override: %s\n", extraSchemaPath.c_str());
            return 2;
        }

        DebugTracer tracer(schema);
        TraceSession session;
        std::string err;
        bool ok = tracer.RunSession(opts, session, err, [&](const TraceEvent& ev) {
            if (quiet) return;
            std::printf("[%llu] tid=%u [%s] %s!%s(",
                        static_cast<unsigned long long>(ev.seq),
                        ev.tid,
                        ev.callerFormatted.empty() ? "?" : ev.callerFormatted.c_str(),
                        ev.module.c_str(), ev.api.c_str());
            for (size_t k = 0; k < ev.args.size(); ++k) {
                if (k > 0) std::printf(", ");
                std::printf("%s=%s", ev.args[k].name.c_str(), ev.args[k].formatted.c_str());
            }
            std::printf(") -> %s", ev.returnFormatted.c_str());
            if (!ev.errorText.empty()) std::printf(" [%s]", ev.errorText.c_str());
            std::printf("\n");
        });

        if (!ok) {
            std::fprintf(stderr, "Trace failed: %s\n", err.c_str());
            return 1;
        }

        std::printf("Trace complete: %zu events, %zu dynamic imports, %zu code transitions, exitCode=%u, unclosedHandles=%zu\n",
                    session.events.size(), session.dynamicImports.size(),
                    session.codeTransitions.size(), session.exitCode, session.leakedHandles.size());
        for (const auto& lk : session.leakedHandles) {
            std::printf("  [LEAK] handle=0x%llX (%s: %s) opened by #%llu %s\n",
                        static_cast<unsigned long long>(lk.handleValue),
                        lk.kind.c_str(), lk.resourceName.c_str(),
                        static_cast<unsigned long long>(lk.openedSeq),
                        lk.openedByApi.c_str());
        }
        for (const auto& ct : session.codeTransitions) {
            std::printf("  [EXEC_TRANSITION] #%llu %s -> 0x%llX (size=0x%llX, %s, entropy=%.2f%s)\n",
                        static_cast<unsigned long long>(ct.seq), ct.api.c_str(),
                        static_cast<unsigned long long>(ct.baseAddress),
                        static_cast<unsigned long long>(ct.size),
                        ct.protectStr.c_str(), ct.entropy,
                        ct.hasPeHeader ? ", PE_HEADER" : "");
        }

        if (!outSessionPath.empty()) {
            nlohmann::json j = session;
            if (!SaveTextFile(outSessionPath, j.dump(2))) {
                std::fprintf(stderr, "Failed to write %s\n", outSessionPath.c_str());
                return 3;
            }
        }
        if (!exportCppPath.empty()) {
            if (!SaveTextFile(exportCppPath, CppReproducer::Generate(session))) {
                std::fprintf(stderr, "Failed to write %s\n", exportCppPath.c_str());
                return 3;
            }
        }
        if (!exportRePath.empty()) {
            if (!SaveTextFile(exportRePath, ReScriptExporter::Generate(session, reFmt))) {
                std::fprintf(stderr, "Failed to write %s\n", exportRePath.c_str());
                return 3;
            }
        }
        return 0;
    }

    if (cmd == "kernel") {
        KernelEtwOptions kopts;
        bool useDriver = false;
        std::string outPath;
        for (size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "--seconds" && i + 1 < args.size()) kopts.durationMs = std::stoul(args[++i]) * 1000;
            else if (args[i] == "--pid" && i + 1 < args.size()) kopts.filterPid = std::stoul(args[++i]);
            else if (args[i] == "--driver") useDriver = true;
            else if (args[i] == "--out" && i + 1 < args.size()) outPath = args[++i];
        }

        TraceSession session;
        session.targetPath = useDriver ? "ToriumDrv.sys" : "NT Kernel Logger (ETW)";
        std::string err;
        bool ok = useDriver ? DriverClient::ReadEvents(session.events, err)
                            : KernelEtwSession::Capture(kopts, session.events, err);
        if (!ok) {
            std::fprintf(stderr, "Kernel capture failed: %s\n", err.c_str());
            return 1;
        }
        std::printf("Captured %zu kernel events.\n", session.events.size());
        for (size_t i = 0; i < session.events.size() && i < 20; ++i) {
            const auto& ev = session.events[i];
            std::printf("  [%llu] pid=%u %s %s\n",
                        static_cast<unsigned long long>(ev.seq),
                        ev.pid, ev.category.c_str(), ev.api.c_str());
        }
        if (!outPath.empty()) {
            nlohmann::json j = session;
            SaveTextFile(outPath, j.dump(2));
        }
        return 0;
    }

    if (cmd == "diff" && args.size() >= 3) {
        TraceSession sa, sb;
        std::string err;
        if (!LoadSessionFile(args[1], sa, err) || !LoadSessionFile(args[2], sb, err)) {
            std::fprintf(stderr, "%s\n", err.c_str());
            return 1;
        }
        auto rep = TraceDiff::Compare(sa, sb);
        bool jsonOut = (args.size() > 3 && args[3] == "--json");
        std::printf("%s\n", jsonOut ? rep.ToJson().dump(2).c_str() : rep.ToText().c_str());
        return 0;
    }

    if (cmd == "export-cpp" && args.size() >= 2) {
        TraceSession s;
        std::string err;
        if (!LoadSessionFile(args[1], s, err)) {
            std::fprintf(stderr, "%s\n", err.c_str());
            return 1;
        }
        std::string cpp = CppReproducer::Generate(s);
        std::string outPath;
        for (size_t i = 2; i + 1 < args.size(); ++i) {
            if (args[i] == "--out") outPath = args[i + 1];
        }
        if (!outPath.empty()) {
            if (!SaveTextFile(outPath, cpp)) {
                std::fprintf(stderr, "Failed to write %s\n", outPath.c_str());
                return 2;
            }
            std::printf("Exported C++20 reproducer to %s\n", outPath.c_str());
        } else {
            std::printf("%s\n", cpp.c_str());
        }
        return 0;
    }

    if (cmd == "export-re" && args.size() >= 2) {
        TraceSession s;
        std::string err;
        if (!LoadSessionFile(args[1], s, err)) {
            std::fprintf(stderr, "%s\n", err.c_str());
            return 1;
        }
        ReScriptFormat fmt = ReScriptFormat::IdaPython;
        std::string outPath;
        for (size_t i = 2; i + 1 < args.size(); ++i) {
            if (args[i] == "--format") fmt = (args[i + 1] == "x64dbg") ? ReScriptFormat::X64Dbg : ReScriptFormat::IdaPython;
            else if (args[i] == "--out") outPath = args[i + 1];
        }
        std::string script = ReScriptExporter::Generate(s, fmt);
        if (!outPath.empty()) {
            if (!SaveTextFile(outPath, script)) {
                std::fprintf(stderr, "Failed to write %s\n", outPath.c_str());
                return 2;
            }
            std::printf("Exported RE annotations to %s\n", outPath.c_str());
        } else {
            std::printf("%s\n", script.c_str());
        }
        return 0;
    }

    PrintHelp();
    return 1;
}

} // namespace torium
